"use client";

import { use, useEffect, useState } from "react";
import Link from "next/link";
import { api, type Asset, type Scan } from "@/lib/api";

const STATUS_STYLES: Record<Scan["status"], string> = {
  done:    "bg-green-700 text-green-100",
  running: "bg-yellow-600 text-yellow-100",
  pending: "bg-gray-700 text-gray-200",
  failed:  "bg-red-700 text-red-100",
};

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

  useEffect(() => {
    let active = true;

    async function load() {
      try {
        const [a, s] = await Promise.all([
          api.assets.get(assetId),
          api.assets.scans(assetId),
        ]);
        if (!active) return;
        setAsset(a);
        setScans(s);
        setError(null);
      } catch (e) {
        if (!active) return;
        setError(e instanceof Error ? e.message : "Failed to load asset");
      } finally {
        if (active) setLoading(false);
      }
    }

    load();
    const interval = setInterval(load, 10_000);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, [assetId]);

  if (loading) {
    return <p className="text-gray-400 animate-pulse">Loading asset…</p>;
  }

  if (error || !asset) {
    return (
      <div className="space-y-4">
        <p className="text-red-400">{error ?? "Asset not found"}</p>
        <Link href="/assets" className="text-sm text-gray-500 hover:text-gray-300">
          ← Back to assets
        </Link>
      </div>
    );
  }

  return (
    <div className="space-y-8 max-w-5xl">
      <div className="flex items-baseline justify-between gap-4 flex-wrap">
        <h1 className="text-2xl font-bold">
          Asset <span className="font-mono text-blue-400">{asset.subnet}</span>
        </h1>
        <Link
          href={`/assets/${asset.id}/scan`}
          className="rounded-lg bg-red-600 hover:bg-red-500 px-4 py-2 text-sm font-semibold transition-colors"
        >
          Trigger new scan →
        </Link>
      </div>

      <div className="text-sm text-gray-400 space-y-1">
        <p>Label: <span className="text-white">{asset.label || asset.subnet}</span></p>
        <p>Subnet: <span className="text-white font-mono">{asset.subnet}</span></p>
        <p>Created: <span className="text-white">{new Date(asset.created_at).toLocaleString()}</span></p>
        <p>Total scans: <span className="text-white">{scans.length}</span></p>
      </div>

      <section>
        <h2 className="text-lg font-semibold mb-3">Scan history</h2>
        {scans.length === 0 ? (
          <p className="text-gray-500 text-sm">No scans yet for this asset.</p>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-gray-800 text-gray-400 text-left">
                <th className="py-2 w-16">#</th>
                <th className="py-2">Target IP</th>
                <th className="py-2 w-28">Status</th>
                <th className="py-2 w-32">Duration</th>
                <th className="py-2 w-40">Started</th>
              </tr>
            </thead>
            <tbody>
              {scans.map((s) => (
                <tr key={s.id} className="border-b border-gray-800/50 hover:bg-gray-900/50">
                  <td className="py-2">
                    <Link
                      href={`/scans/${s.id}`}
                      className="text-blue-400 hover:underline font-mono"
                    >
                      #{s.id}
                    </Link>
                  </td>
                  <td className="py-2 font-mono">{s.target_ip}</td>
                  <td className="py-2">
                    <span
                      className={`text-xs px-2 py-0.5 rounded-full font-semibold uppercase ${
                        STATUS_STYLES[s.status]
                      }`}
                    >
                      {s.status}
                    </span>
                  </td>
                  <td className="py-2 text-gray-400">
                    {s.duration_ms ? `${s.duration_ms}ms` : "—"}
                  </td>
                  <td className="py-2 text-gray-400 text-xs">
                    {s.started_at ? new Date(s.started_at).toLocaleString() : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <div className="pt-2">
        <Link href="/assets" className="text-sm text-gray-500 hover:text-gray-300">
          ← Back to assets
        </Link>
      </div>
    </div>
  );
}
