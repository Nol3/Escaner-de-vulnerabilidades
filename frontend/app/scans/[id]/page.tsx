"use client";

import { use, useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowUpRight,
  Download,
  FileDown,
  GitCompareArrows,
  ShieldAlert,
  Sparkles,
  XCircle,
} from "lucide-react";
import { api, type Scan, type ScanDetail, type ScanDiff } from "@/lib/api";
import {
  EmptyState,
  ErrorPanel,
  PageHeader,
  Panel,
  SeverityBadge,
  StatusPill,
} from "@/components/ui";
import {
  PRIORITY_TONE_CLASS,
  countBySeverity,
  formatEpss,
  matchLabel,
  maxPriority,
  priorityBreakdown,
  priorityLabel,
  priorityTone,
  sortVulnerabilities,
} from "@/lib/priority";

export default function ScanDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = use(params);
  const scanId = Number(id);

  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [fetchError, setFetchError] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const [cancelError, setCancelError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [relatedScans, setRelatedScans] = useState<Scan[]>([]);
  const [compareId, setCompareId] = useState("");
  const [diff, setDiff] = useState<ScanDiff | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [diffError, setDiffError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const data = await api.scans.get(scanId);
      setScan(data);
      setFetchError(null);
      if (data.status === "done") {
        const scans = await api.scans.list(50, undefined, "done", data.target_ip);
        setRelatedScans(scans.filter((s) => s.id !== data.id));
      }
    } catch (err) {
      setFetchError(err instanceof Error ? err.message : "Failed to load scan");
    } finally {
      setLoading(false);
    }
  }, [scanId]);

  useEffect(() => {
    let active = true;
    void load();
    const interval = setInterval(() => {
      if (!active) return;
      // Poll only while the current scan is in flight.
      setScan((current) => {
        if (current && current.status !== "running" && current.status !== "pending") {
          return current;
        }
        void load();
        return current;
      });
    }, 5000);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, [load, reloadKey]);

  useEffect(() => {
    if (!compareId) {
      setDiff(null);
      return;
    }
    let active = true;
    setDiffLoading(true);
    setDiffError(null);
    api.scans
      .diff(Number(compareId), scanId)
      .then((data) => {
        if (active) setDiff(data);
      })
      .catch((err) => {
        if (active) setDiffError(err instanceof Error ? err.message : "Diff failed");
      })
      .finally(() => {
        if (active) setDiffLoading(false);
      });
    return () => {
      active = false;
    };
  }, [compareId, scanId]);

  async function handleCancel() {
    if (!scan) return;
    if (!confirm(`Cancel scan #${scan.id}?`)) return;
    setCancelling(true);
    setCancelError(null);
    try {
      await api.scans.cancel(scanId);
      await load();
    } catch (err) {
      setCancelError(err instanceof Error ? err.message : "Cancel failed");
    } finally {
      setCancelling(false);
    }
  }

  if (loading) {
    return (
      <div className="space-y-6" role="status" aria-label="Loading scan">
        <div className="skeleton h-8 w-60" />
        <div className="grid gap-4 sm:grid-cols-4">
          <div className="skeleton h-24" />
          <div className="skeleton h-24" />
          <div className="skeleton h-24" />
          <div className="skeleton h-24" />
        </div>
        <div className="skeleton h-72" />
      </div>
    );
  }

  if (fetchError || !scan) {
    return (
      <div className="space-y-5">
        <Link href="/scans" className="inline-flex items-center gap-1.5 text-sm text-slate-400 hover:text-slate-200">
          <ArrowLeft size={14} aria-hidden /> Back to scans
        </Link>
        <ErrorPanel
          message={fetchError ?? "Scan not found"}
          onRetry={() => {
            setLoading(true);
            setReloadKey((k) => k + 1);
          }}
        />
      </div>
    );
  }

  const openPorts = scan.ports.filter((p) => p.state === "open");
  const allVulns = sortVulnerabilities(
    openPorts.flatMap((p) =>
      p.vulnerabilities.map((v) => ({
        ...v,
        port: p.port,
        service: p.service,
      })),
    ),
  );
  const severityCounts = countBySeverity(allVulns);
  const topPriority = maxPriority(allVulns);
  const kevCount = allVulns.filter((v) => v.is_kev).length;
  const inFlight = scan.status === "running" || scan.status === "pending";

  return (
    <div className="space-y-8">
      <div>
        <Link
          href="/scans"
          className="mb-4 inline-flex items-center gap-1.5 text-sm text-slate-400 hover:text-slate-200"
        >
          <ArrowLeft size={14} aria-hidden /> Back to scans
        </Link>
        <PageHeader
          eyebrow="Assessment report"
          title={
            <span className="flex flex-wrap items-center gap-3">
              Scan #{scan.id}
              <StatusPill status={scan.status} />
            </span>
          }
          subtitle={
            <>
              Target <span className="font-mono text-slate-200">{scan.target_ip}</span> ·{" "}
              {scan.duration_ms !== null && scan.duration_ms !== undefined
                ? `${scan.duration_ms}ms`
                : "duration pending"}{" "}
              ·{" "}
              {scan.finished_at
                ? new Date(scan.finished_at).toLocaleString()
                : scan.started_at
                  ? `started ${new Date(scan.started_at).toLocaleString()}`
                  : "queued"}
            </>
          }
          actions={
            <>
              {inFlight && (
                <button
                  type="button"
                  onClick={handleCancel}
                  disabled={cancelling}
                  className="btn-danger"
                >
                  <XCircle size={14} aria-hidden />
                  {cancelling ? "Cancelling…" : "Cancel scan"}
                </button>
              )}
              {scan.status === "done" && (
                <>
                  <a
                    href={`/api/v1/reports/${scan.id}/csv`}
                    className="btn-secondary"
                  >
                    <Download size={14} aria-hidden /> CSV
                  </a>
                  <a
                    href={`/api/v1/reports/${scan.id}/pdf`}
                    target="_blank"
                    rel="noreferrer"
                    className="btn-primary"
                  >
                    <FileDown size={14} aria-hidden /> PDF report
                  </a>
                </>
              )}
            </>
          }
        />
      </div>

      {cancelError && <ErrorPanel message={cancelError} />}
      {inFlight && (
        <p className="flex items-center gap-2 text-sm text-amber-200">
          <span className="h-2 w-2 animate-pulse rounded-full bg-amber-300" aria-hidden />
          Scan in progress — auto-refreshing every 5 seconds…
        </p>
      )}

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Panel className="p-5">
          <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-400">Open ports</p>
          <p className="mt-2 text-3xl font-bold text-white">{openPorts.length}</p>
        </Panel>
        <Panel className="p-5">
          <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-400">CVE matches</p>
          <p className="mt-2 text-3xl font-bold text-white">{allVulns.length}</p>
        </Panel>
        <Panel className="p-5">
          <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-400">Top priority</p>
          <p className={`mt-2 text-3xl font-bold ${
            topPriority >= 85
              ? "text-rose-300"
              : topPriority >= 70
                ? "text-orange-300"
                : topPriority >= 45
                  ? "text-amber-200"
                  : topPriority > 0
                    ? "text-sky-300"
                    : "text-white"
          }`}>
            {topPriority > 0 ? topPriority : "—"}
          </p>
          <p className="mt-1 text-[11px] text-slate-500">
            {topPriority > 0 ? `${priorityLabel(topPriority)} / 100` : "no findings"}
          </p>
        </Panel>
        <Panel className="p-5">
          <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-400">CISA KEV</p>
          <p className={`mt-2 text-3xl font-bold ${kevCount > 0 ? "text-amber-200" : "text-white"}`}>
            {kevCount}
          </p>
          <p className="mt-1 text-[11px] text-slate-500">known exploited</p>
        </Panel>
      </div>

      {inFlight ? (
        <EmptyState title="Assessment still running">
          Findings will rank by priority (CVSS · EPSS · KEV · match confidence) as soon as the scan
          completes.
        </EmptyState>
      ) : allVulns.length === 0 ? (
        <EmptyState
          title="No CVE matches in this scan"
          actionHref="/assets"
          actionLabel="Review authorized assets"
        >
          {openPorts.length} open port{openPorts.length === 1 ? "" : "s"} detected. The scan does not
          perform exploitation or authenticated checks, so absence of matches is not proof of safety.
        </EmptyState>
      ) : (
        <Panel className="p-5 md:p-6">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-cyan-300/80">
                Explainable triage
              </p>
              <h2 className="mt-1 text-xl font-semibold text-white">Why these CVEs come first</h2>
              <p className="mt-1 max-w-2xl text-sm text-slate-400">
                Priority ranks 0–100: CVSS (50%) + EPSS (20%) + CISA KEV (25%) + match confidence
                (5%). A keyword match is lower confidence than an exact CPE product/version match.
              </p>
            </div>
            <GithubStyleLegend />
          </div>

          <ol className="mt-5 space-y-3">
            {allVulns.map((v, index) => {
              const tone = priorityTone(v.priority);
              return (
                <li
                  key={`${v.id}-${v.port}`}
                  className="rounded-xl border border-white/[0.07] bg-white/[0.02] p-4"
                >
                  <div className="flex flex-wrap items-start gap-3">
                    <span className="flex h-7 w-7 flex-shrink-0 items-center justify-center rounded-lg border border-white/10 bg-white/[0.03] font-mono text-xs text-slate-300">
                      {index + 1}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <a
                          href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cve_id)}`}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 font-mono text-sm font-semibold text-cyan-300 hover:text-cyan-200"
                        >
                          {v.cve_id} <ArrowUpRight size={12} aria-hidden />
                        </a>
                        <span
                          className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider ${PRIORITY_TONE_CLASS[tone]}`}
                        >
                          Priority {v.priority}/100
                        </span>
                        <SeverityBadge severity={v.severity} />
                        <span className="font-mono text-xs text-slate-500">
                          port {v.port} · {v.service || "?"}
                        </span>
                      </div>

                      <p className="mt-2 text-sm leading-relaxed text-slate-300">{v.description}</p>

                      <div className="mt-3 flex flex-wrap gap-1.5 text-[11px]">
                        <FactorChip>CVSS {v.cvss_score.toFixed(1)}</FactorChip>
                        <FactorChip>EPSS {formatEpss(v.epss_score)}</FactorChip>
                        <FactorChip accent={v.is_kev}>
                          {v.is_kev ? "KEV CISA · explotado" : "no KEV"}
                        </FactorChip>
                        <FactorChip accent={v.matched_by === "cpe"}>
                          match {matchLabel(v.matched_by)} · {Math.round((v.confidence ?? 0) * 100)}%
                        </FactorChip>
                      </div>

                      <p className="mt-2 font-mono text-[10px] text-slate-500">
                        {priorityBreakdown(v)}
                      </p>
                    </div>
                  </div>
                </li>
              );
            })}
          </ol>
        </Panel>
      )}

      {scan.status === "done" && (
        <Panel className="p-5 md:p-6">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-cyan-300/80">
                Change review
              </p>
              <h2 className="mt-1 text-lg font-semibold text-white">Compare with a previous scan</h2>
            </div>
            <GitCompareArrows size={17} className="text-cyan-300/60" aria-hidden />
          </div>

          {relatedScans.length === 0 ? (
            <p className="mt-3 text-sm text-slate-400">
              No other completed scans for <span className="font-mono">{scan.target_ip}</span> yet.
            </p>
          ) : (
            <>
              <div className="mt-4 max-w-sm">
                <label htmlFor="compare-scan" className="mb-1.5 block text-xs text-slate-400">
                  Baseline scan
                </label>
                <select
                  id="compare-scan"
                  className="field"
                  value={compareId}
                  onChange={(e) => setCompareId(e.target.value)}
                >
                  <option value="">Select a previous scan…</option>
                  {relatedScans.map((s) => (
                    <option key={s.id} value={s.id}>
                      #{s.id} · {s.finished_at ? new Date(s.finished_at).toLocaleString() : s.status}
                    </option>
                  ))}
                </select>
              </div>

              {diffLoading && (
                <p className="mt-4 text-sm text-slate-400" role="status">
                  Computing diff…
                </p>
              )}
              {diffError && (
                <div className="mt-4">
                  <ErrorPanel message={diffError} />
                </div>
              )}
              {diff && (
                <div className="mt-5 space-y-4">
                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                    <DiffMetric label="New CVEs" value={diff.new_vulnerabilities.length} tone="danger" />
                    <DiffMetric label="Resolved CVEs" value={diff.resolved_vulnerabilities.length} tone="good" />
                    <DiffMetric label="New open ports" value={diff.new_open_ports.length} />
                    <DiffMetric label="Closed ports" value={diff.closed_ports.length} />
                  </div>
                  {(diff.new_vulnerabilities.length > 0 || diff.resolved_vulnerabilities.length > 0) && (
                    <div className="grid gap-4 md:grid-cols-2">
                      <DiffList
                        title="New in this scan"
                        items={diff.new_vulnerabilities}
                        empty="No new CVEs"
                        tone="danger"
                      />
                      <DiffList
                        title="Resolved since baseline"
                        items={diff.resolved_vulnerabilities}
                        empty="No resolved CVEs"
                        tone="good"
                      />
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </Panel>
      )}

      <Panel className="p-5 md:p-6">
        <div className="flex items-center justify-between gap-3">
          <div>
            <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-cyan-300/80">
              Observed services
            </p>
            <h2 className="mt-1 text-lg font-semibold text-white">Open Ports</h2>
          </div>
          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
            {severityCounts.CRITICAL} critical · {severityCounts.HIGH} high
          </span>
        </div>

        {openPorts.length === 0 ? (
          <p className="mt-3 text-sm text-slate-500">No open ports found.</p>
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full min-w-[620px] text-sm">
              <thead>
                <tr className="border-b border-white/[0.07] text-left font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  <th className="px-2 py-2.5">Port</th>
                  <th className="px-2 py-2.5">Service</th>
                  <th className="px-2 py-2.5">Version</th>
                  <th className="px-2 py-2.5">CVEs</th>
                  <th className="px-2 py-2.5">Banner</th>
                </tr>
              </thead>
              <tbody>
                {openPorts.map((p) => (
                  <tr key={p.id} className="border-b border-white/[0.045] last:border-0 hover:bg-white/[0.025]">
                    <td className="px-2 py-3 font-mono font-semibold text-cyan-300">{p.port}</td>
                    <td className="px-2 py-3 text-slate-200">{p.service || "—"}</td>
                    <td className="px-2 py-3 font-mono text-xs text-slate-300">{p.version || "—"}</td>
                    <td className="px-2 py-3">
                      {p.vulnerabilities.length > 0 ? (
                        <span className="rounded-full border border-rose-400/30 bg-rose-400/10 px-2 py-0.5 font-mono text-xs font-semibold text-rose-300">
                          {p.vulnerabilities.length}
                        </span>
                      ) : (
                        <span className="text-slate-600">—</span>
                      )}
                    </td>
                    <td className="max-w-xs truncate px-2 py-3 font-mono text-xs text-slate-500">
                      {p.banner || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <p className="flex items-start gap-2 text-[11px] leading-relaxed text-slate-500">
        <ShieldAlert size={13} className="mt-0.5 flex-shrink-0 text-amber-300/70" aria-hidden />
        Findings are triage guidance from version matching, not proof of exploitability. Validate in
        an authorized lab before remediation planning.
      </p>
    </div>
  );
}

function GithubStyleLegend() {
  return (
    <div className="hidden items-center gap-2 rounded-lg border border-white/[0.07] bg-white/[0.02] px-3 py-2 font-mono text-[10px] text-slate-400 sm:flex">
      <Sparkles size={12} className="text-cyan-300" aria-hidden />
      0–100 priority score
    </div>
  );
}

function FactorChip({
  children,
  accent = false,
}: {
  children: React.ReactNode;
  accent?: boolean;
}) {
  return (
    <span
      className={`rounded-md border px-2 py-0.5 font-mono text-[10px] ${
        accent
          ? "border-amber-400/25 bg-amber-400/10 text-amber-200"
          : "border-white/[0.08] bg-white/[0.03] text-slate-400"
      }`}
    >
      {children}
    </span>
  );
}

function DiffMetric({
  label,
  value,
  tone = "neutral",
}: {
  label: string;
  value: number;
  tone?: "neutral" | "danger" | "good";
}) {
  const cls =
    tone === "danger"
      ? "text-rose-300"
      : tone === "good"
        ? "text-emerald-300"
        : "text-white";
  return (
    <div className="rounded-lg border border-white/[0.07] bg-white/[0.02] px-3 py-2.5">
      <p className="font-mono text-[10px] uppercase tracking-wider text-slate-500">{label}</p>
      <p className={`mt-1 text-xl font-bold ${cls}`}>{value}</p>
    </div>
  );
}

function DiffList({
  title,
  items,
  empty,
  tone,
}: {
  title: string;
  items: { cve_id: string; severity: string; cvss_score: number; port: number; service: string }[];
  empty: string;
  tone: "danger" | "good";
}) {
  return (
    <div className="rounded-lg border border-white/[0.07] bg-white/[0.02] p-3">
      <p className={`font-mono text-[10px] uppercase tracking-wider ${tone === "danger" ? "text-rose-300" : "text-emerald-300"}`}>
        {title}
      </p>
      {items.length === 0 ? (
        <p className="mt-2 text-xs text-slate-500">{empty}</p>
      ) : (
        <ul className="mt-2 space-y-1.5">
          {items.map((v) => (
            <li key={`${v.cve_id}-${v.port}`} className="flex items-center justify-between gap-2 text-xs">
              <span className="font-mono text-slate-200">{v.cve_id}</span>
              <span className="text-slate-500">
                {v.port}/{v.service} · CVSS {v.cvss_score.toFixed(1)}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
