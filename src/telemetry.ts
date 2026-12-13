// ---------------------------------------------------------------------------
// Metrics and tracing.
//
// Metrics: a small in-process registry (counters + a duration histogram),
// rendered in Prometheus text format at GET /metrics on the HTTP transport and
// shown in the web UI. No dependency.
//
// Tracing: spans through the vendor-neutral @opentelemetry/api. The API is a
// no-op until the operator registers an SDK in the same process, e.g.
//   node --require @opentelemetry/auto-instrumentations-node/register build/index.js
// with OTEL_EXPORTER_OTLP_ENDPOINT set — so tracing costs nothing unless wanted.
// ---------------------------------------------------------------------------

type Labels = Record<string, string>;

const counters = new Map<string, { help: string; values: Map<string, number> }>();
const HISTOGRAM_BUCKETS_MS = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000];
const histograms = new Map<
  string,
  { help: string; series: Map<string, { buckets: number[]; sum: number; count: number }> }
>();
const startedAt = Date.now();

function labelKey(labels: Labels): string {
  return JSON.stringify(Object.entries(labels).sort(([a], [b]) => a.localeCompare(b)));
}

function renderLabels(key: string): string {
  const entries = JSON.parse(key) as Array<[string, string]>;
  if (entries.length === 0) return "";
  return `{${entries.map(([k, v]) => `${k}="${String(v).replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n")}"`).join(",")}}`;
}

export function incCounter(name: string, help: string, labels: Labels = {}, by = 1): void {
  let c = counters.get(name);
  if (!c) {
    c = { help, values: new Map() };
    counters.set(name, c);
  }
  const k = labelKey(labels);
  c.values.set(k, (c.values.get(k) ?? 0) + by);
}

export function observeHistogram(name: string, help: string, labels: Labels, valueMs: number): void {
  let h = histograms.get(name);
  if (!h) {
    h = { help, series: new Map() };
    histograms.set(name, h);
  }
  const k = labelKey(labels);
  let s = h.series.get(k);
  if (!s) {
    s = { buckets: HISTOGRAM_BUCKETS_MS.map(() => 0), sum: 0, count: 0 };
    h.series.set(k, s);
  }
  HISTOGRAM_BUCKETS_MS.forEach((b, i) => {
    if (valueMs <= b) s!.buckets[i] += 1;
  });
  s.sum += valueMs;
  s.count += 1;
}

export function recordToolCall(tool: string, outcome: "ok" | "error", durationMs: number, connection?: string): void {
  const labels: Labels = { tool, outcome, ...(connection ? { connection } : {}) };
  incCounter("mssql_mcp_tool_calls_total", "Tool calls by tool, outcome and connection.", labels);
  observeHistogram("mssql_mcp_tool_duration_ms", "Tool call duration in milliseconds.", { tool }, durationMs);
}

export function recordAuditMetric(entry: Record<string, unknown>): void {
  if (entry.event === "query") {
    incCounter("mssql_mcp_queries_total", "Queries executed by mssql_query and related tools.", {
      mode: String(entry.mode ?? "unknown"),
    });
  }
  if (entry.event === "rejected") {
    incCounter("mssql_mcp_rejected_total", "Statements rejected by the guard or policy.", {
      reason: String(entry.category ?? "guard"),
    });
  }
}

export interface Gauge {
  name: string;
  help: string;
  value: number;
  labels?: Labels;
}

export function renderPrometheus(gauges: Gauge[] = []): string {
  const lines: string[] = [];
  lines.push("# HELP mssql_mcp_uptime_seconds Process uptime.");
  lines.push("# TYPE mssql_mcp_uptime_seconds gauge");
  lines.push(`mssql_mcp_uptime_seconds ${Math.round((Date.now() - startedAt) / 1000)}`);
  const gaugeNames = new Set<string>();
  for (const g of gauges) {
    if (!gaugeNames.has(g.name)) {
      lines.push(`# HELP ${g.name} ${g.help}`);
      lines.push(`# TYPE ${g.name} gauge`);
      gaugeNames.add(g.name);
    }
    lines.push(`${g.name}${renderLabels(labelKey(g.labels ?? {}))} ${g.value}`);
  }
  for (const [name, c] of counters) {
    lines.push(`# HELP ${name} ${c.help}`);
    lines.push(`# TYPE ${name} counter`);
    for (const [k, v] of c.values) lines.push(`${name}${renderLabels(k)} ${v}`);
  }
  for (const [name, h] of histograms) {
    lines.push(`# HELP ${name} ${h.help}`);
    lines.push(`# TYPE ${name} histogram`);
    for (const [k, s] of h.series) {
      const base = JSON.parse(k) as Array<[string, string]>;
      HISTOGRAM_BUCKETS_MS.forEach((b, i) => {
        lines.push(`${name}_bucket${renderLabels(JSON.stringify([...base, ["le", String(b)]]))} ${s.buckets[i]}`);
      });
      lines.push(`${name}_bucket${renderLabels(JSON.stringify([...base, ["le", "+Inf"]]))} ${s.count}`);
      lines.push(`${name}_sum${renderLabels(k)} ${s.sum}`);
      lines.push(`${name}_count${renderLabels(k)} ${s.count}`);
    }
  }
  return lines.join("\n") + "\n";
}

export function metricsSnapshot(): {
  uptimeSeconds: number;
  toolCalls: Array<{ tool: string; outcome: string; connection?: string; count: number }>;
} {
  const toolCalls: Array<{ tool: string; outcome: string; connection?: string; count: number }> = [];
  const c = counters.get("mssql_mcp_tool_calls_total");
  for (const [k, v] of c?.values ?? []) {
    const o = Object.fromEntries(JSON.parse(k) as Array<[string, string]>);
    toolCalls.push({ tool: o.tool, outcome: o.outcome, connection: o.connection, count: v });
  }
  return { uptimeSeconds: Math.round((Date.now() - startedAt) / 1000), toolCalls };
}

// --- Tracing ------------------------------------------------------------------

interface SpanLike {
  setAttribute(k: string, v: string | number | boolean): void;
  recordException(e: unknown): void;
  setStatus(s: { code: number; message?: string }): void;
  end(): void;
}

let tracer: { startSpan(name: string, opts?: unknown): SpanLike } | null | undefined;

function getTracer(): typeof tracer {
  if (tracer !== undefined) return tracer;
  try {
    // Optional: present when the operator installed an OpenTelemetry setup.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const api = require("@opentelemetry/api");
    tracer = api.trace.getTracer("mssql-mcp-server");
  } catch {
    tracer = null;
  }
  return tracer;
}

export function startToolSpan(
  tool: string,
  attrs: Record<string, string | number | boolean | undefined>
): { end(outcome: "ok" | "error", err?: unknown): void } {
  const t = getTracer();
  if (!t) return { end() {} };
  const span = t.startSpan(`mcp.tool ${tool}`);
  span.setAttribute("mcp.tool.name", tool);
  span.setAttribute("db.system", "mssql");
  for (const [k, v] of Object.entries(attrs)) if (v !== undefined) span.setAttribute(k, v);
  return {
    end(outcome, err) {
      if (outcome === "error") {
        if (err) span.recordException(err);
        span.setStatus({ code: 2, message: err instanceof Error ? err.message : undefined });
      }
      span.end();
    },
  };
}
