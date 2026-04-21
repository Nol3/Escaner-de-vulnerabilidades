import { api } from "@/lib/api";
import { RiskChart } from "@/components/features/RiskChart";

export const revalidate = 30;

export default async function DashboardPage() {
  let risk = null;
  try {
    risk = await api.dashboard.risk();
  } catch {
    /* backend may not be running in dev */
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
