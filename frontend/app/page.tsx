import { cookies } from "next/headers";
import Link from "next/link";
import { AlertTriangle, ArrowRight, FileSearch, Radar, Server, ShieldAlert } from "lucide-react";
import { serverRequest, type DashboardStats, type RiskSummary } from "@/lib/api";
import { ACCESS_COOKIE_NAME } from "@/lib/auth";
import { RiskChart } from "@/components/features/RiskChart";
import { PageHeader, Panel } from "@/components/ui";

export default async function DashboardPage() {
  const cookieStore = await cookies();
  const token = cookieStore.get(ACCESS_COOKIE_NAME)?.value ?? "";

  let risk: RiskSummary | null = null;
  let stats: DashboardStats | null = null;
  let loadError: string | null = null;
  try {
    [risk, stats] = await Promise.all([
      serverRequest<RiskSummary>("/scans/dashboard/risk", token),
      serverRequest<DashboardStats>("/scans/dashboard/stats", token),
    ]);
  } catch (err) {
    loadError = err instanceof Error ? err.message : "Backend unavailable";
  }

  const cards = [
    {
      label: "Assets",
      value: risk?.total_assets ?? "—",
      icon: Radar,
      hint: "Authorized CIDRs",
    },
    {
      label: "Scans",
      value: risk?.total_scans ?? "—",
      icon: FileSearch,
      hint: "Port assessments",
    },
    {
      label: "Open Ports",
      value: risk?.open_ports ?? "—",
      icon: Server,
      hint: "Across latest scans",
    },
    {
      label: "Critical",
      value: risk?.critical ?? "—",
      icon: ShieldAlert,
      hint: "CVE severity critical",
      danger: (risk?.critical ?? 0) > 0,
    },
  ];

  return (
    <div className="space-y-8">
      <PageHeader
        eyebrow="Security posture"
        title="Security Posture Dashboard"
        subtitle="Authorized network assessments with explainable CVE prioritization (CVSS · EPSS · CISA KEV). Only scan assets you own or have written permission to test."
        actions={
          <>
            <Link href="/assets" className="btn-secondary">
              Manage assets <ArrowRight size={14} aria-hidden />
            </Link>
            <Link href="/scans" className="btn-primary">
              Open scans <ArrowRight size={14} aria-hidden />
            </Link>
          </>
        }
      />

      {loadError && (
        <div
          role="alert"
          className="flex flex-wrap items-center gap-3 rounded-xl border border-rose-400/25 bg-rose-400/[0.06] px-4 py-3 text-sm text-rose-200"
        >
          <AlertTriangle size={15} aria-hidden />
          <span className="min-w-0 flex-1 break-words">
            Could not load dashboard data: {loadError}
          </span>
          <Link href="/" className="btn-secondary !py-1.5 text-xs">
            Retry
          </Link>
        </div>
      )}

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        {cards.map(({ label, value, icon: Icon, hint, danger }) => (
          <Panel
            key={label}
            className={`panel-hover p-5 ${danger ? "border-rose-400/30 bg-rose-400/[0.04]" : ""}`}
          >
            <div className="flex items-start justify-between gap-2">
              <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-slate-400">
                {label}
              </p>
              <Icon
                size={16}
                className={danger ? "text-rose-300" : "text-cyan-300/80"}
                aria-hidden
              />
            </div>
            <p className="mt-3 text-3xl font-bold tracking-tight text-white">{value}</p>
            <p className="mt-1 text-[11px] text-slate-500">{hint}</p>
          </Panel>
        ))}
      </div>

      <div className="grid gap-6 lg:grid-cols-[1.35fr_1fr]">
        {risk ? (
          <RiskChart data={risk} />
        ) : (
          <Panel className="p-6">
            <h2 className="text-sm font-semibold uppercase tracking-[0.16em] text-slate-300">
              Vulnerabilities by Severity
            </h2>
            <p className="mt-3 text-sm text-slate-400">
              Severity distribution will appear after the backend responds.
            </p>
          </Panel>
        )}

        <Panel className="p-6">
          <div className="flex items-center justify-between gap-3">
            <div>
              <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-cyan-300/80">
                Triage queue
              </p>
              <h2 className="mt-1 text-lg font-semibold text-white">Recent scans</h2>
            </div>
            <Link href="/scans" className="text-xs text-cyan-300 hover:text-cyan-200">
              View all →
            </Link>
          </div>

          {stats && stats.recent_scan_ids.length > 0 ? (
            <ul className="mt-4 space-y-2">
              {stats.recent_scan_ids.slice(0, 6).map((id) => (
                <li key={id}>
                  <Link
                    href={`/scans/${id}`}
                    className="flex items-center justify-between rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2 text-sm transition-colors hover:border-cyan-400/25 hover:bg-white/[0.04]"
                  >
                    <span className="font-mono text-cyan-300">#{id}</span>
                    <span className="text-xs text-slate-400">Open report →</span>
                  </Link>
                </li>
              ))}
            </ul>
          ) : (
            <div className="mt-4 rounded-lg border border-dashed border-white/10 px-4 py-8 text-center text-sm text-slate-400">
              {loadError ? "Scans are unavailable while the API is offline." : "No scans yet. Trigger one from an asset."}
            </div>
          )}

          <div className="mt-5 grid grid-cols-2 gap-2 text-xs">
            <div className="rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2">
              <p className="font-mono text-[10px] uppercase tracking-wider text-slate-500">Done</p>
              <p className="mt-1 text-lg font-semibold text-emerald-300">
                {stats?.scans_by_status.done ?? "—"}
              </p>
            </div>
            <div className="rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2">
              <p className="font-mono text-[10px] uppercase tracking-wider text-slate-500">In queue</p>
              <p className="mt-1 text-lg font-semibold text-amber-200">
                {stats
                  ? stats.scans_by_status.pending + stats.scans_by_status.running
                  : "—"}
              </p>
            </div>
          </div>
        </Panel>
      </div>
    </div>
  );
}
