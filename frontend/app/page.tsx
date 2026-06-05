import { cookies } from "next/headers";
import { serverRequest, type RiskSummary } from "@/lib/api";
import { ACCESS_COOKIE_NAME } from "@/lib/auth";
import { RiskChart } from "@/components/features/RiskChart";

export default async function DashboardPage() {
  const cookieStore = await cookies();
  const token = cookieStore.get(ACCESS_COOKIE_NAME)?.value ?? "";

  let risk: RiskSummary | null = null;
  try {
    risk = await serverRequest<RiskSummary>("/scans/dashboard/risk", token);
  } catch {
    /* backend may not be running */
  }

  const stats = [
    { label: "Assets",     value: risk?.total_assets ?? "—" },
    { label: "Scans",      value: risk?.total_scans ?? "—" },
    { label: "Open Ports", value: risk?.open_ports ?? "—" },
    { label: "Critical",   value: risk?.critical ?? "—", danger: true },
  ];

  return (
    <div className="space-y-8">
      <h1 className="text-2xl font-bold">Security Posture Dashboard</h1>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {stats.map((s) => (
          <div
            key={s.label}
            className={`rounded-xl border p-5 ${
              s.danger ? "border-red-700 bg-red-950" : "border-gray-800 bg-gray-900"
            }`}
          >
            <p className="text-xs uppercase tracking-widest text-gray-400">{s.label}</p>
            <p className="mt-1 text-3xl font-bold">{s.value}</p>
          </div>
        ))}
      </div>

      {risk && <RiskChart data={risk} />}
    </div>
  );
}
