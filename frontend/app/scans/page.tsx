"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { FileDown, FileText, Filter, RefreshCw } from "lucide-react";
import { api, type Scan } from "@/lib/api";
import {
  EmptyState,
  ErrorPanel,
  PageHeader,
  Panel,
  StatusPill,
} from "@/components/ui";

const POLL_INTERVAL_MS = 10_000;

export default function ScansPage() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState("");
  const [targetIp, setTargetIp] = useState("");
  const [applied, setApplied] = useState({ status: "", targetIp: "" });
  const [reloadKey, setReloadKey] = useState(0);

  const load = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        const data = await api.scans.list(
          50,
          undefined,
          applied.status || undefined,
          applied.targetIp || undefined,
        );
        setScans(data);
        setError(null);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load scans");
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [applied],
  );

  useEffect(() => {
    let active = true;
    void load();
    const interval = setInterval(() => {
      if (active) void load(true);
    }, POLL_INTERVAL_MS);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, [load, reloadKey]);

  function applyFilters(e: React.FormEvent) {
    e.preventDefault();
    setApplied({ status, targetIp: targetIp.trim() });
  }

  const hasFilters = Boolean(applied.status || applied.targetIp);

  return (
    <div className="space-y-8">
      <PageHeader
        eyebrow="Assessment queue"
        title="Scans"
        subtitle="Every assessment run, newest first. Auto-refreshes every 10 seconds while work is in the queue."
        actions={
          <button
            type="button"
            onClick={() => setReloadKey((k) => k + 1)}
            className="btn-secondary"
          >
            <RefreshCw size={14} aria-hidden /> Refresh
          </button>
        }
      />

      <Panel className="p-5">
        <form onSubmit={applyFilters} className="flex flex-wrap items-end gap-3">
          <div className="min-w-40">
            <label htmlFor="scan-status-filter" className="mb-1.5 block text-xs text-slate-400">
              Status
            </label>
            <select
              id="scan-status-filter"
              className="field"
              value={status}
              onChange={(e) => setStatus(e.target.value)}
            >
              <option value="">All statuses</option>
              <option value="pending">Pending</option>
              <option value="running">Running</option>
              <option value="done">Done</option>
              <option value="failed">Failed</option>
            </select>
          </div>
          <div className="min-w-48 flex-1">
            <label htmlFor="scan-target-filter" className="mb-1.5 block text-xs text-slate-400">
              Target IP
            </label>
            <input
              id="scan-target-filter"
              className="field font-mono"
              placeholder="10.0.0.10"
              value={targetIp}
              onChange={(e) => setTargetIp(e.target.value)}
            />
          </div>
          <button type="submit" className="btn-primary">
            <Filter size={14} aria-hidden /> Filter
          </button>
          {hasFilters && (
            <button
              type="button"
              className="btn-secondary"
              onClick={() => {
                setStatus("");
                setTargetIp("");
                setApplied({ status: "", targetIp: "" });
              }}
            >
              Clear
            </button>
          )}
        </form>
      </Panel>

      {error && (
        <ErrorPanel message={error} onRetry={() => setReloadKey((k) => k + 1)} />
      )}

      {loading ? (
        <div className="space-y-2" role="status" aria-label="Loading scans">
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="skeleton h-14" />
          ))}
        </div>
      ) : scans.length === 0 ? (
        <EmptyState
          title={hasFilters ? "No scans match these filters" : "No scans yet"}
          actionHref={hasFilters ? "/scans" : "/assets"}
          actionLabel={hasFilters ? "Clear filters" : "Go to Assets"}
        >
          {hasFilters
            ? "Try a different status or target IP."
            : "Trigger a scan from an authorized asset to populate the assessment history."}
        </EmptyState>
      ) : (
        <Panel className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-sm">
              <thead>
                <tr className="border-b border-white/[0.07] text-left font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  <th className="px-5 py-3">#</th>
                  <th className="px-4 py-3">Target IP</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Duration</th>
                  <th className="px-4 py-3">Started</th>
                  <th className="px-5 py-3 text-right">Reports</th>
                </tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id} className="border-b border-white/[0.045] last:border-0 hover:bg-white/[0.025]">
                    <td className="px-5 py-3.5">
                      <Link
                        href={`/scans/${s.id}`}
                        className="font-mono text-cyan-300 hover:text-cyan-200"
                      >
                        #{s.id}
                      </Link>
                    </td>
                    <td className="px-4 py-3.5 font-mono text-slate-200">{s.target_ip}</td>
                    <td className="px-4 py-3.5">
                      <StatusPill status={s.status} />
                    </td>
                    <td className="px-4 py-3.5 text-slate-400">
                      {s.duration_ms ? `${s.duration_ms}ms` : "—"}
                    </td>
                    <td className="px-4 py-3.5 text-xs text-slate-400">
                      {s.started_at ? new Date(s.started_at).toLocaleString() : "—"}
                    </td>
                    <td className="px-5 py-3.5">
                      <div className="flex items-center justify-end gap-3">
                        <Link
                          href={`/scans/${s.id}`}
                          className="inline-flex items-center gap-1 text-xs text-slate-300 hover:text-white"
                        >
                          <FileText size={12} aria-hidden /> Details
                        </Link>
                        {s.status === "done" && (
                          <>
                            <a
                              href={`/api/v1/reports/${s.id}/pdf`}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 text-xs text-cyan-300 hover:text-cyan-200"
                            >
                              <FileDown size={12} aria-hidden /> PDF
                            </a>
                            <a
                              href={`/api/v1/reports/${s.id}/csv`}
                              className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-slate-200"
                            >
                              CSV
                            </a>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </div>
  );
}
