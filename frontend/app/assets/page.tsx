"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { ArrowRight, Radar, RotateCw, Search } from "lucide-react";
import { api, type Asset } from "@/lib/api";
import { NewAssetForm } from "@/components/features/NewAssetForm";
import { DeleteAssetButton } from "@/components/features/DeleteAssetButton";
import {
  EmptyState,
  ErrorPanel,
  PageHeader,
  Panel,
  StatusPill,
} from "@/components/ui";

export default function AssetsPage() {
  const [assets, setAssets] = useState<Asset[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [label, setLabel] = useState("");
  const [applied, setApplied] = useState({ q: "", label: "" });
  const [reloadKey, setReloadKey] = useState(0);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.assets.list({
        q: applied.q || undefined,
        label: applied.label || undefined,
      });
      setAssets(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load assets");
    } finally {
      setLoading(false);
    }
  }, [applied]);

  useEffect(() => {
    void load();
  }, [load, reloadKey]);

  function applyFilters(e: React.FormEvent) {
    e.preventDefault();
    setApplied({ q: q.trim(), label: label.trim() });
  }

  const hasFilters = Boolean(applied.q || applied.label);

  return (
    <div className="space-y-8">
      <PageHeader
        eyebrow="Authorized scope"
        title="Trusted Assets"
        subtitle="CIDR blocks and hosts you are explicitly authorized to assess. Each scan must target an IP inside one of these assets."
        actions={
          <button
            type="button"
            onClick={() => setReloadKey((k) => k + 1)}
            className="btn-secondary"
          >
            <RotateCw size={14} aria-hidden /> Refresh
          </button>
        }
      />

      <Panel className="p-5">
        <div className="mb-4 flex items-center justify-between gap-3">
          <h2 className="text-sm font-semibold text-white">Add authorized asset</h2>
          <span className="hidden font-mono text-[10px] uppercase tracking-wider text-slate-500 sm:inline">
            IPv4 / CIDR
          </span>
        </div>
        <NewAssetForm onCreated={() => setReloadKey((k) => k + 1)} />
      </Panel>

      <Panel className="p-5">
        <form onSubmit={applyFilters} className="flex flex-wrap items-end gap-3">
          <div className="min-w-48 flex-1">
            <label htmlFor="asset-search" className="mb-1.5 block text-xs text-slate-400">
              Search subnet
            </label>
            <input
              id="asset-search"
              className="field font-mono"
              placeholder="10.0.0.0/8"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </div>
          <div className="min-w-44 flex-1">
            <label htmlFor="asset-label-filter" className="mb-1.5 block text-xs text-slate-400">
              Label contains
            </label>
            <input
              id="asset-label-filter"
              className="field"
              placeholder="prod, lab, dmz…"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
            />
          </div>
          <button type="submit" className="btn-primary">
            <Search size={14} aria-hidden /> Filter
          </button>
          {hasFilters && (
            <button
              type="button"
              className="btn-secondary"
              onClick={() => {
                setQ("");
                setLabel("");
                setApplied({ q: "", label: "" });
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
        <div className="space-y-2" role="status" aria-label="Loading assets">
          {Array.from({ length: 4 }).map((_, i) => (
            <div key={i} className="skeleton h-14" />
          ))}
        </div>
      ) : assets.length === 0 ? (
        <EmptyState
          title={hasFilters ? "No assets match these filters" : "No authorized assets yet"}
          actionHref={undefined}
          actionLabel={undefined}
        >
          {hasFilters
            ? "Clear the filters or add a new CIDR above."
            : "Add the first CIDR block above to start an authorized assessment."}
        </EmptyState>
      ) : (
        <Panel className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px] text-sm">
              <thead>
                <tr className="border-b border-white/[0.07] text-left font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  <th className="px-5 py-3">Subnet</th>
                  <th className="px-4 py-3">Label</th>
                  <th className="px-4 py-3">Last scan</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Vulns</th>
                  <th className="px-5 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {assets.map((a) => (
                  <tr
                    key={a.id}
                    className="border-b border-white/[0.045] last:border-0 hover:bg-white/[0.025]"
                  >
                    <td className="px-5 py-3.5">
                      <Link
                        href={`/assets/${a.id}`}
                        className="font-mono text-sm text-cyan-300 hover:text-cyan-200"
                      >
                        {a.subnet}
                      </Link>
                    </td>
                    <td className="px-4 py-3.5 text-slate-300">
                      {a.label || <span className="text-slate-600">—</span>}
                    </td>
                    <td className="px-4 py-3.5 text-xs text-slate-400">
                      {a.last_scanned_at
                        ? new Date(a.last_scanned_at).toLocaleDateString()
                        : "Never"}
                    </td>
                    <td className="px-4 py-3.5">
                      {a.latest_scan_status ? (
                        <StatusPill status={a.latest_scan_status} />
                      ) : (
                        <span className="text-xs text-slate-600">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3.5">
                      {a.vulnerability_count > 0 ? (
                        <span className="rounded-full border border-rose-400/30 bg-rose-400/10 px-2 py-0.5 font-mono text-xs font-semibold text-rose-300">
                          {a.vulnerability_count}
                        </span>
                      ) : (
                        <span className="text-slate-600">—</span>
                      )}
                    </td>
                    <td className="px-5 py-3.5">
                      <div className="flex items-center justify-end gap-2">
                        <Link
                          href={`/assets/${a.id}`}
                          className="rounded-md px-2 py-1 text-xs text-slate-300 transition-colors hover:bg-white/[0.05] hover:text-white"
                        >
                          Details
                        </Link>
                        <Link
                          href={`/assets/${a.id}/scan`}
                          className="inline-flex items-center gap-1 rounded-md border border-cyan-400/25 bg-cyan-400/10 px-2.5 py-1 text-xs font-medium text-cyan-200 transition-colors hover:bg-cyan-400/15"
                        >
                          Scan now <ArrowRight size={11} aria-hidden />
                        </Link>
                        <DeleteAssetButton
                          assetId={a.id}
                          onDeleted={() => setReloadKey((k) => k + 1)}
                        />
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      <p className="flex items-start gap-2 text-[11px] leading-relaxed text-slate-500">
        <Radar size={13} className="mt-0.5 flex-shrink-0 text-cyan-300/60" aria-hidden />
        Scans are restricted to the asset CIDR and deployment allowlists. Only assess systems you own
        or have written authorization to test.
      </p>
    </div>
  );
}
