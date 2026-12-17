"use client";

import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from "recharts";
import type { RiskSummary } from "@/lib/api";
import { Panel } from "@/components/ui";

const COLORS: Record<string, string> = {
  critical: "#fb7185",
  high: "#fb923c",
  medium: "#facc15",
  low: "#38bdf8",
};

export function RiskChart({ data }: { data: RiskSummary }) {
  const chartData = ["critical", "high", "medium", "low"].map((sev) => ({
    name: sev.charAt(0).toUpperCase() + sev.slice(1),
    count: data[sev as keyof RiskSummary] as number,
    color: COLORS[sev],
  }));
  const total = chartData.reduce((sum, row) => sum + row.count, 0);

  return (
    <Panel className="p-6">
      <div className="flex items-center justify-between gap-3">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-cyan-300/80">
            Exposure profile
          </p>
          <h2 className="mt-1 text-lg font-semibold text-white">
            Vulnerabilities by Severity
          </h2>
        </div>
        <span className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
          open findings
        </span>
      </div>

      {total === 0 ? (
        <div className="mt-5">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {chartData.map((row) => (
              <div
                key={row.name}
                className="rounded-xl border border-white/[0.07] bg-white/[0.02] px-3 py-3"
              >
                <span
                  className="mb-1.5 block h-1.5 w-6 rounded-full"
                  style={{ backgroundColor: row.color }}
                  aria-hidden
                />
                <p className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                  {row.name}
                </p>
                <p className="mt-0.5 text-2xl font-bold text-white">0</p>
              </div>
            ))}
          </div>
          <p className="mt-4 rounded-lg border border-dashed border-white/10 px-3 py-3 text-xs text-slate-400">
            No CVE matches recorded yet. Run an authorized scan against an asset with
            service/version banners to populate this distribution.
          </p>
        </div>
      ) : (
      <div className="mt-5">
        <ResponsiveContainer width="100%" height={240}>
          <BarChart data={chartData} margin={{ top: 4, right: 4, bottom: 0, left: -20 }}>
            <XAxis
              dataKey="name"
              tick={{ fill: "#94a3b8", fontSize: 12 }}
              axisLine={false}
              tickLine={false}
            />
            <YAxis
              allowDecimals={false}
              tick={{ fill: "#64748b", fontSize: 11 }}
              axisLine={false}
              tickLine={false}
            />
            <Tooltip
              cursor={{ fill: "rgba(148, 163, 184, 0.06)" }}
              contentStyle={{
                background: "#0b1426",
                border: "1px solid rgba(148, 163, 184, 0.2)",
                borderRadius: 10,
                color: "#e2e8f0",
                fontSize: 12,
              }}
              labelStyle={{ color: "#f8fafc" }}
            />
            <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={56}>
              {chartData.map((d) => (
                <Cell key={d.name} fill={d.color} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
      )}
    </Panel>
  );
}
