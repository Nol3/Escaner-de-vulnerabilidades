"use client";

import { use, useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { ArrowLeft, ArrowRight, Clock3, FileSearch, Plus, Radar } from "lucide-react";
import { api, type Asset, type Scan } from "@/lib/api";
import {
  EmptyState,
  ErrorPanel,
  PageHeader,
  Panel,
  StatusPill,
} from "@/components/ui";

export default function AssetDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = use(params);
  const assetId = Number(id);

  const [asset, setAsset] = useState<Asset | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  const load = useCallback(async () => {
    try {
      const [a, s] = await Promise.all([
        api.assets.get(assetId),
        api.assets.scans(assetId),
      ]);
      setAsset(a);
      setScans(s);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load asset");
    } finally {
      setLoading(false);
    }
  }, [assetId]);

  useEffect(() => {
    let active = true;
    void load();
    const interval = setInterval(() => {
      if (active) void load();
    }, 10_000);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, [load, reloadKey]);

  if (loading) {
    return (
      <div className="space-y-6" role="status" aria-label="Loading asset">
        <div className="skeleton h-8 w-72" />
        <div className="grid gap-4 md:grid-cols-3">
          <div className="skeleton h-24" />
          <div className="skeleton h-24" />
          <div className="skeleton h-24" />
        </div>
        <div className="skeleton h-52" />
      </div>
    );
  }

  if (error || !asset) {
    return (
      <div className="space-y-5">
        <Link href="/assets" className="inline-flex items-center gap-1.5 text-sm text-slate-400 hover:text-slate-200">
          <ArrowLeft size={14} aria-hidden /> Back to assets
        </Link>
        <ErrorPanel
          message={error ?? "Asset not found"}
          onRetry={() => {
            setLoading(true);
            setReloadKey((k) => k + 1);
          }}
        />
      </div>
    );
  }

  return (
    <div className="space-y-8">
      <div>
        <Link
          href="/assets"
          className="mb-4 inline-flex items-center gap-1.5 text-sm text-slate-400 hover:text-slate-200"
        >
          <ArrowLeft size={14} aria-hidden /> Back to assets
        </Link>
        <PageHeader
          eyebrow="Authorized asset"
          title={
            <span className="flex flex-wrap items-baseline gap-2">
              Asset <span className="font-mono text-cyan-300">{asset.subnet}</span>
            </span>
          }
          subtitle={asset.label || "No label assigned. Scans must stay inside this CIDR."}
          actions={
            <Link href={`/assets/${asset.id}/scan`} className="btn-primary">
              <Plus size={15} aria-hidden /> Trigger new scan
            </Link>
          }
        />
      </div>

      <div className="grid gap-4 sm:grid-cols-3">
        <Panel className="p-5">
          <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-400">Scans</p>
          <p className="mt-2 text-3xl font-bold text-white">{scans.length}</p>
          <p className="mt-1 flex items-center gap-1.5 text-[11px] text-slate-500">
            <FileSearch size={12} aria-hidden /> total assessments
          </p>
        </Panel>
        <Panel className="p-5">
          <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-400">Vulnerabilities</p>
          <p className={`mt-2 text-3xl font-bold ${asset.vulnerability_count > 0 ? "text-rose-300" : "text-white"}`}>
            {asset.vulnerability_count}
          </p>
          <p className="mt-1 text-[11px] text-slate-500">latest scan CVE matches</p>
        </Panel>
        <Panel className="p-5">
          <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-400">Created</p>
          <p className="mt-2 text-lg font-semibold text-white">
            {new Date(asset.created_at).toLocaleDateString()}
          </p>
          <p className="mt-1 flex items-center gap-1.5 text-[11px] text-slate-500">
            <Clock3 size={12} aria-hidden /> authorized scope entry
          </p>
        </Panel>
      </div>

      <Panel className="p-5 md:p-6">
        <div className="mb-4 flex items-center justify-between gap-3">
          <div>
            <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-cyan-300/80">History</p>
            <h2 className="mt-1 text-lg font-semibold text-white">Scan history</h2>
          </div>
          <Radar size={16} className="text-cyan-300/60" aria-hidden />
        </div>

        {scans.length === 0 ? (
          <EmptyState
            title="No scans yet for this asset"
            actionHref={`/assets/${asset.id}/scan`}
            actionLabel="Trigger first scan"
          >
            Launch an authorized assessment against an IP inside {asset.subnet}.
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[620px] text-sm">
              <thead>
                <tr className="border-b border-white/[0.07] text-left font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  <th className="px-2 py-2.5">#</th>
                  <th className="px-2 py-2.5">Target IP</th>
                  <th className="px-2 py-2.5">Status</th>
                  <th className="px-2 py-2.5">Duration</th>
                  <th className="px-2 py-2.5">Started</th>
                  <th className="px-2 py-2.5 text-right">Report</th>
                </tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id} className="border-b border-white/[0.045] last:border-0 hover:bg-white/[0.025]">
                    <td className="px-2 py-3">
                      <Link href={`/scans/${s.id}`} className="font-mono text-cyan-300 hover:text-cyan-200">
                        #{s.id}
                      </Link>
                    </td>
                    <td className="px-2 py-3 font-mono text-slate-200">{s.target_ip}</td>
                    <td className="px-2 py-3">
                      <StatusPill status={s.status} />
                    </td>
                    <td className="px-2 py-3 text-slate-400">
                      {s.duration_ms ? `${s.duration_ms}ms` : "—"}
                    </td>
                    <td className="px-2 py-3 text-xs text-slate-400">
                      {s.started_at ? new Date(s.started_at).toLocaleString() : "—"}
                    </td>
                    <td className="px-2 py-3 text-right">
                      <Link
                        href={`/scans/${s.id}`}
                        className="inline-flex items-center gap-1 text-xs text-cyan-300 hover:text-cyan-200"
                      >
                        Details <ArrowRight size={11} aria-hidden />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
