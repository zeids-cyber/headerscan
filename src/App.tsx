import { useRef, useState } from "react";
import type { ReactNode } from "react";
import { analyzeRawHeaders } from "./lib/analyzer";
import { ipClassLabel } from "./lib/ip";
import { SAMPLES } from "./lib/samples";
import type { AnalysisResult, Finding, SenderIdentity } from "./types";

const VERDICT: Record<string, string> = {
  pass: "border-emerald-500/60 bg-emerald-500/10 text-emerald-400",
  fail: "border-red-500/60 bg-red-500/10 text-red-400",
  none: "border-slate-600 bg-slate-800/50 text-slate-400",
};
const SEVERITY: Record<Finding["severity"], string> = {
  suspicious: "border-red-500/40 bg-red-500/10 text-red-400",
  warning: "border-amber-500/40 bg-amber-500/10 text-amber-400",
  info: "border-slate-700 bg-slate-800/60 text-slate-400",
};
const BTN = "rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500";

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="border-b border-slate-800 px-4 py-4">
      <h2 className="mb-3 text-xs font-semibold text-slate-400">{title}</h2>
      {children}
    </div>
  );
}

function Identity({ label, id, mismatch }: { label: string; id: SenderIdentity | null; mismatch: boolean }) {
  return (
    <div className="grid grid-cols-[100px_1fr] gap-2 border-b border-slate-800/80 py-2 text-sm">
      <span className="text-slate-500">{label}</span>
      {id && id.raw ? (
        <span className="break-all font-mono text-slate-200">
          {id.email || id.raw}
          {mismatch && <span className="ml-2 rounded bg-amber-500/15 px-1.5 py-0.5 text-xs text-amber-300">domain mismatch</span>}
        </span>
      ) : (
        <span className="font-mono text-slate-500">Not present</span>
      )}
    </div>
  );
}

function buildReport(r: AnalysisResult): string {
  return [
    "HeaderScan report",
    `Generated: ${r.parsedAt}`,
    `Headers parsed: ${r.rawHeaderCount}`,
    "",
    "Authentication",
    ...r.auth.map((a) => `  ${a.name}: ${a.verdict.toUpperCase()} (${a.raw})`),
    "",
    "Sender identity",
    `  From:        ${r.sender.from.raw || "(missing)"}`,
    `  Reply-To:    ${r.sender.replyTo?.raw || "Not present"}`,
    `  Return-Path: ${r.sender.returnPath?.raw || "Not present"}`,
    "",
    "Relay path (origin to destination)",
    ...r.hops.map((h, i) => `  ${i + 1}. ${h.label}${h.isOrigin ? " [ORIGIN]" : ""}, ${h.ip ?? "no IP"}, ${h.timestamp}`),
    "",
    `Originating IP: ${r.originatingIp ?? "not found"}${r.originatingIpClass ? ` (${ipClassLabel(r.originatingIpClass)})` : ""}`,
    "",
    "Findings",
    ...r.findings.map((f) => `  [${f.severity.toUpperCase()}] ${f.text}`),
    "",
  ].join("\n");
}

export default function App() {
  const [raw, setRaw] = useState("");
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [nextSample, setNextSample] = useState(0);
  const [dragging, setDragging] = useState(false);
  const [copied, setCopied] = useState(false);
  const fileRef = useRef<HTMLInputElement | null>(null);

  const analyze = (input: string) => {
    if (!input.trim()) {
      setResult(null);
      return setError("Paste raw email headers or drop a .eml file to analyze.");
    }
    if (!/^[A-Za-z0-9-]+:\s*.+/m.test(input)) {
      setResult(null);
      return setError('That does not look like email headers. Try "Show original" or "View source" in your mail client.');
    }
    try {
      setResult(analyzeRawHeaders(input));
      setError(null);
    } catch {
      setResult(null);
      setError("Could not parse those headers. Check for truncated or corrupted lines.");
    }
  };

  const readFile = (file: File) => {
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === "string" ? reader.result : "";
      setRaw(text);
      analyze(text);
    };
    reader.onerror = () => setError("Could not read that file.");
    reader.readAsText(file);
  };

  const loadSample = () => {
    const sample = SAMPLES[nextSample];
    setRaw(sample.raw);
    setNextSample((nextSample + 1) % SAMPLES.length);
    analyze(sample.raw);
  };

  const download = () => {
    if (!result) return;
    const url = URL.createObjectURL(new Blob([buildReport(result)], { type: "text/plain;charset=utf-8" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `headerscan-report-${Date.now()}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setError("Could not copy to the clipboard.");
    }
  };

  return (
    <div className="min-h-screen">
      <header className="flex h-12 items-center justify-between border-b border-slate-800 px-4 sm:px-6">
        <span className="font-mono text-sm font-semibold text-slate-100">headerscan</span>
        <span className="text-xs text-slate-500">Runs in your browser. Nothing is uploaded.</span>
      </header>

      <main className="mx-auto grid max-w-6xl gap-6 px-4 py-5 sm:px-6 lg:grid-cols-2">
        <section
          onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            const f = e.dataTransfer.files?.[0];
            if (f) readFile(f);
          }}
          className={`h-fit rounded-lg border bg-[#121821] p-4 ${dragging ? "border-dashed border-blue-500" : "border-slate-800"}`}
        >
          <h1 className="text-base font-semibold text-slate-100">Raw email headers</h1>
          <p className="mb-3 mt-1 text-xs text-slate-500">
            Paste headers from "Show original" or "View source", or drop a .eml file here.
          </p>
          <textarea
            value={raw}
            onChange={(e) => setRaw(e.target.value)}
            onKeyDown={(e) => { if ((e.metaKey || e.ctrlKey) && e.key === "Enter") analyze(raw); }}
            spellCheck={false}
            aria-label="Raw email headers"
            className="min-h-[320px] w-full resize-y rounded border border-slate-800 bg-[#0B0F14] p-3 font-mono text-[13px] text-slate-200 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
          />
          <div className="mt-3 flex flex-wrap gap-2">
            <button type="button" onClick={() => analyze(raw)} className={`${BTN} bg-slate-800`}>Analyze (Ctrl+Enter)</button>
            <button type="button" onClick={loadSample} className={BTN}>Load sample</button>
            <button type="button" onClick={() => fileRef.current?.click()} className={BTN}>Upload .eml</button>
            <button type="button" onClick={() => { setRaw(""); setResult(null); setError(null); }} className={BTN}>Clear</button>
            <input
              ref={fileRef}
              type="file"
              accept=".eml,message/rfc822,text/plain"
              className="hidden"
              onChange={(e) => { const f = e.target.files?.[0]; if (f) readFile(f); e.target.value = ""; }}
            />
          </div>
          <p className="mt-2 text-xs text-slate-500">
            Samples are fabricated and use RFC 5737 documentation IPs, so nothing points at a real host.
          </p>
        </section>

        <section className="min-w-0 rounded-lg border border-slate-800 bg-[#121821]">
          {error && <div className="border-b border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-300">{error}</div>}

          {!result ? (
            <p className="px-6 py-16 text-center text-sm text-slate-500">Paste headers or drop a .eml file to see the report.</p>
          ) : (
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-2.5">
                <span className="font-mono text-xs text-slate-500">
                  {result.rawHeaderCount} headers, {result.hops.length} hops, {result.findings.length} findings
                </span>
                <div className="flex gap-2">
                  <button type="button" onClick={() => copy(buildReport(result))} className={BTN}>{copied ? "Copied" : "Copy report"}</button>
                  <button type="button" onClick={download} className={BTN}>Download .txt</button>
                </div>
              </div>

              <Section title="Authentication">
                {result.auth.map((a) => (
                  <div key={a.name} className="grid grid-cols-[64px_64px_1fr] items-center gap-2 border-b border-slate-800/80 py-2">
                    <span className="font-mono text-sm font-bold">{a.name}</span>
                    <span className={`rounded border px-1.5 py-0.5 text-center font-mono text-xs uppercase ${VERDICT[a.verdict]}`}>{a.verdict}</span>
                    <span title={a.raw} className="truncate font-mono text-xs text-slate-500">{a.raw}</span>
                  </div>
                ))}
              </Section>

              <Section title="Sender identity">
                <Identity label="From" id={result.sender.from} mismatch={false} />
                <Identity label="Reply-To" id={result.sender.replyTo} mismatch={result.sender.replyToMismatch} />
                <Identity label="Return-Path" id={result.sender.returnPath} mismatch={result.sender.returnPathMismatch} />
              </Section>

              <Section title="Relay path (origin to destination)">
                {result.hops.length === 0 ? (
                  <p className="font-mono text-xs text-slate-500">No Received headers found.</p>
                ) : (
                  <ol className="space-y-3">
                    {result.hops.map((h) => (
                      <li key={h.index} className="border-l-2 border-slate-700 pl-3">
                        <div className="flex flex-wrap items-center gap-2 font-mono text-sm text-slate-200">
                          {h.label}
                          {h.isOrigin && <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-xs text-amber-400">origin</span>}
                          {h.isInternal && <span className="rounded bg-slate-800 px-1.5 py-0.5 text-xs text-slate-400">internal</span>}
                        </div>
                        <div className="break-all font-mono text-xs text-slate-500">
                          {h.ip ?? "IP unavailable"}
                          {h.ipClass && h.ipClass !== "public" ? ` (${ipClassLabel(h.ipClass)})` : ""}
                          {" - "}{h.timestamp}
                        </div>
                      </li>
                    ))}
                  </ol>
                )}
              </Section>

              <Section title="Originating IP">
                {result.originatingIp ? (
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded border border-slate-800 bg-[#0B0F14] px-4 py-3">
                    <div>
                      <div className="break-all font-mono text-lg font-semibold">{result.originatingIp}</div>
                      <div className="text-xs text-slate-500">
                        First external hop. Look this up next.
                        {result.originatingIpClass ? ` Class: ${ipClassLabel(result.originatingIpClass)}.` : ""}
                      </div>
                    </div>
                    <button type="button" onClick={() => copy(result.originatingIp ?? "")} className={BTN}>Copy IP</button>
                  </div>
                ) : (
                  <p className="font-mono text-xs text-slate-500">No originating IP found in the Received headers.</p>
                )}
              </Section>

              <Section title="Findings">
                {result.findings.map((f, i) => (
                  <div key={i} className="flex items-start gap-3 border-b border-slate-800/80 py-2.5 text-sm last:border-b-0">
                    <span className={`mt-0.5 shrink-0 rounded border px-1.5 py-0.5 font-mono text-xs ${SEVERITY[f.severity]}`}>{f.severity}</span>
                    <span className="leading-snug">{f.text}</span>
                  </div>
                ))}
                <p className="mt-2 text-xs text-slate-600">Rule-based findings only. There is no numeric score because header checks show inconsistencies, not certainty.</p>
              </Section>

              <details className="px-4 py-3">
                <summary className="cursor-pointer text-xs text-slate-500 hover:text-slate-300">Not in v1 (roadmap)</summary>
                <ul className="mt-3 list-inside list-disc space-y-1 text-xs text-slate-400">
                  <li>Live IP reputation lookups (VirusTotal, AbuseIPDB): needs API keys and network access</li>
                  <li>Attachment analysis: v1 reads headers only</li>
                  <li>Saved history and accounts: nothing is stored</li>
                  <li>Live DNS checks of SPF, DKIM and DMARC records: v1 reads the receiver's verdicts from the headers</li>
                  <li>Numeric threat score: left out on purpose</li>
                </ul>
              </details>
            </div>
          )}
        </section>
      </main>

      <footer className="mx-auto max-w-6xl px-4 pb-6 text-xs text-slate-600 sm:px-6">
        headerscan - client-side email header analyzer - MIT license
      </footer>
    </div>
  );
}
