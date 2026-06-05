"use client";

import { use, useEffect, useState } from "react";
import Link from "next/link";
import { api, type ScanDetail, type Vulnerability } from "@/lib/api";

const SEV_STYLES: Record<Vulnerability["severity"], string> = {
  CRITICAL: "bg-red-700 text-red-100",
  HIGH:     "bg-orange-600 text-orange-100",
  MEDIUM:   "bg-yellow-600 text-yellow-100",
  LOW:      "bg-blue-700 text-blue-100",
  NONE:     "bg-gray-700 text-gray-300",
};

export default function ScanDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = use(params);
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [fetchError, setFetchError] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const [cancelError, setCancelError] = useState<string | null>(null);

  async function handleCancel() {
    if (!scan) return;
    if (!confirm(`Cancel scan #${scan.id}?`)) return;
    setCancelling(true);
    setCancelError(null);
    try {
      await api.scans.cancel(Number(id));
      const refreshed = await api.scans.get(Number(id));
      setScan(refreshed);
    } catch (e) {
      setCancelError(e instanceof Error ? e.message : "Cancel failed");
    } finally {
      setCancelling(false);
    }
  }

  useEffect(() => {
    let active = true;
    let interval: ReturnType<typeof setInterval>;

    async function fetchScan() {
      try {
        const data = await api.scans.get(Number(id));
        if (!active) return;
        setScan(data);
        setLoading(false);
        if (data.status !== "running" && data.status !== "pending") {
          clearInterval(interval);
        }
      } catch (e) {
        if (!active) return;
        setFetchError(e instanceof Error ? e.message : "Failed to load scan");
        setLoading(false);
        clearInterval(interval);
      }
    }

    fetchScan();
    interval = setInterval(fetchScan, 5000);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, [id]);

  if (loading) {
    return <p className="text-gray-400 animate-pulse">Loading scan…</p>;
  }

  if (fetchError || !scan) {
    return (
      <div className="space-y-4">
        <p className="text-red-400">{fetchError ?? "Scan not found"}</p>
        <Link href="/scans" className="text-sm text-gray-500 hover:text-gray-300">
          ← Back to scans
        </Link>
      </div>
    );
  }

  const openPorts = scan.ports.filter((p) => p.state === "open");
  const allVulns = openPorts.flatMap((p) =>
    p.vulnerabilities.map((v) => ({ ...v, port: p.port, service: p.service }))
  );

  return (
    <div className="space-y-8 max-w-5xl">
      {/* Header */}
      <div className="flex items-baseline justify-between gap-4 flex-wrap">
        <div className="flex items-baseline gap-4">
          <h1 className="text-2xl font-bold">Scan #{scan.id}</h1>
          <span
            className={`text-xs px-2 py-0.5 rounded-full font-semibold uppercase ${
              scan.status === "done"
                ? "bg-green-700"
                : scan.status === "running"
                ? "bg-yellow-600 animate-pulse"
                : scan.status === "failed"
                ? "bg-red-700"
                : "bg-gray-700"
            }`}
          >
            {scan.status}
          </span>
        </div>
        <div className="flex gap-2">
          {(scan.status === "running" || scan.status === "pending") && (
            <button
              type="button"
              onClick={handleCancel}
              disabled={cancelling}
              className="rounded-lg bg-gray-700 hover:bg-gray-600 disabled:opacity-50 px-4 py-2 text-sm font-semibold transition-colors"
            >
              {cancelling ? "Cancelling…" : "Cancel scan"}
            </button>
          )}
          {scan.status === "done" && (
            <a
              href={`/api/v1/reports/${scan.id}/pdf`}
              target="_blank"
              rel="noreferrer"
              className="rounded-lg bg-red-600 hover:bg-red-500 px-4 py-2 text-sm font-semibold transition-colors"
            >
              Download PDF Report ↓
            </a>
          )}
        </div>
      </div>
      {cancelError && (
        <p className="text-xs text-red-400">{cancelError}</p>
      )}

      {/* Meta */}
      <div className="text-sm text-gray-400 space-y-1">
        <p>Target: <span className="text-white font-mono">{scan.target_ip}</span></p>
        <p>Duration: <span className="text-white">{scan.duration_ms ? `${scan.duration_ms}ms` : "—"}</span></p>
        <p>Open ports: <span className="text-white">{openPorts.length}</span></p>
        <p>Vulnerabilities: <span className="text-white">{allVulns.length}</span></p>
      </div>

      {(scan.status === "running" || scan.status === "pending") && (
        <p className="text-yellow-400 text-sm animate-pulse">
          Scan in progress — auto-refreshing every 5s…
        </p>
      )}

      {/* Ports table */}
      <section>
        <h2 className="text-lg font-semibold mb-3">Open Ports</h2>
        {openPorts.length === 0 ? (
          <p className="text-gray-500 text-sm">No open ports found.</p>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-gray-800 text-gray-400">
                <th className="py-2 text-left w-16">Port</th>
                <th className="py-2 text-left w-24">Service</th>
                <th className="py-2 text-left">Version</th>
                <th className="py-2 text-left w-16">CVEs</th>
                <th className="py-2 text-left">Banner</th>
              </tr>
            </thead>
            <tbody>
              {openPorts.map((p) => (
                <tr key={p.id} className="border-b border-gray-800/50 hover:bg-gray-900/50">
                  <td className="py-2 font-mono font-bold text-red-400">{p.port}</td>
                  <td className="py-2">{p.service || "—"}</td>
                  <td className="py-2 font-mono text-xs text-gray-300">{p.version || "—"}</td>
                  <td className="py-2">
                    {p.vulnerabilities.length > 0 && (
                      <span className="text-xs bg-red-900 text-red-300 px-1.5 py-0.5 rounded font-mono">
                        {p.vulnerabilities.length}
                      </span>
                    )}
                  </td>
                  <td className="py-2 font-mono text-xs text-gray-500 truncate max-w-xs">
                    {p.banner || "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {/* CVE table */}
      {allVulns.length > 0 && (
        <section>
          <h2 className="text-lg font-semibold mb-3">Vulnerabilities</h2>
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-gray-800 text-gray-400">
                <th className="py-2 text-left w-36">CVE ID</th>
                <th className="py-2 text-left w-24">Port</th>
                <th className="py-2 text-left w-20">CVSS</th>
                <th className="py-2 text-left w-24">Severity</th>
                <th className="py-2 text-left">Description</th>
              </tr>
            </thead>
            <tbody>
              {allVulns
                .sort((a, b) => b.cvss_score - a.cvss_score)
                .map((v) => (
                  <tr
                    key={v.id}
                    className="border-b border-gray-800/50 hover:bg-gray-900/50"
                  >
                    <td className="py-2">
                      <a
                        href={`https://nvd.nist.gov/vuln/detail/${v.cve_id}`}
                        target="_blank"
                        rel="noreferrer"
                        className="font-mono text-blue-400 hover:underline text-xs"
                      >
                        {v.cve_id}
                      </a>
                    </td>
                    <td className="py-2 font-mono text-red-400">
                      {v.port}/{v.service || "?"}
                    </td>
                    <td className="py-2 font-mono text-xs">{v.cvss_score.toFixed(1)}</td>
                    <td className="py-2">
                      <span
                        className={`text-xs px-2 py-0.5 rounded-full font-semibold ${
                          SEV_STYLES[v.severity]
                        }`}
                      >
                        {v.severity}
                      </span>
                    </td>
                    <td className="py-2 text-gray-400 text-xs max-w-md truncate">
                      {v.description}
                    </td>
                  </tr>
                ))}
            </tbody>
          </table>
        </section>
      )}

      <div className="pt-2">
        <Link href="/scans" className="text-sm text-gray-500 hover:text-gray-300">
          ← Back to scans
        </Link>
      </div>
    </div>
  );
}
