import Link from "next/link";
import { cookies } from "next/headers";
import { serverRequest, type Scan } from "@/lib/api";

const STATUS_STYLES: Record<Scan["status"], string> = {
  done:    "bg-green-700 text-green-100",
  running: "bg-yellow-600 text-yellow-100",
  pending: "bg-gray-700 text-gray-200",
  failed:  "bg-red-700 text-red-100",
};

export default async function ScansPage() {
  const cookieStore = await cookies();
  const token = cookieStore.get("vuln-scanner-token")?.value ?? "";

  let scans: Scan[] = [];
  try {
    scans = await serverRequest<Scan[]>("/scans", token);
  } catch {
    // backend unavailable at build time
  }

  return (
    <div className="space-y-6 max-w-5xl">
      <h1 className="text-2xl font-bold">Scans</h1>

      {scans.length === 0 ? (
        <p className="text-gray-400">
          No scans yet. Trigger one from the{" "}
          <Link href="/assets" className="underline text-blue-400">
            Assets
          </Link>{" "}
          page.
        </p>
      ) : (
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-gray-800 text-gray-400 text-left">
              <th className="py-2 w-16">#</th>
              <th className="py-2">Target IP</th>
              <th className="py-2 w-28">Status</th>
              <th className="py-2 w-32">Duration</th>
              <th className="py-2 w-40">Started</th>
              <th className="py-2 w-24">Report</th>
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
                <td className="py-2">
                  {s.status === "done" && (
                    <a
                      href={`/api/v1/reports/${s.id}/pdf`}
                      className="text-xs text-blue-400 hover:underline"
                      target="_blank"
                      rel="noreferrer"
                    >
                      PDF ↓
                    </a>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
