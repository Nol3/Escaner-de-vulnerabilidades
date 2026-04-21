import { api } from "@/lib/api";
import { severityColor } from "@/lib/utils";
import { notFound } from "next/navigation";

export const revalidate = 10;

export default async function ScanDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  let scan;
  try {
    scan = await api.scans.get(Number(id));
  } catch {
    notFound();
  }

  return (
    <div className="space-y-6 max-w-5xl">
      <div className="flex items-baseline gap-4">
        <h1 className="text-2xl font-bold">Scan #{scan.id}</h1>
        <span className={`text-xs px-2 py-0.5 rounded-full font-semibold uppercase ${
          scan.status === "done"    ? "bg-green-700" :
          scan.status === "running" ? "bg-yellow-600" :
          scan.status === "failed"  ? "bg-red-700"   : "bg-gray-700"
        }`}>{scan.status}</span>
      </div>

      <div className="text-sm text-gray-400 space-y-1">
        <p>Target: <span className="text-white font-mono">{scan.target_ip}</span></p>
        <p>Duration: <span className="text-white">{scan.duration_ms}ms</span></p>
        <p>Open ports: <span className="text-white">{scan.ports.filter(p => p.state === "open").length}</span></p>
      </div>

      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-gray-800 text-gray-400">
            <th className="py-2 text-left w-16">Port</th>
            <th className="py-2 text-left w-24">Service</th>
            <th className="py-2 text-left">Version</th>
            <th className="py-2 text-left">Banner</th>
          </tr>
        </thead>
        <tbody>
          {scan.ports.map((p) => (
            <tr key={p.id} className="border-b border-gray-800/50 hover:bg-gray-900/50">
              <td className="py-2 font-mono font-bold text-red-400">{p.port}</td>
              <td className="py-2">{p.service || "—"}</td>
              <td className="py-2 font-mono text-xs text-gray-300">{p.version || "—"}</td>
              <td className="py-2 font-mono text-xs text-gray-500 truncate max-w-xs">
                {p.banner || "—"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
