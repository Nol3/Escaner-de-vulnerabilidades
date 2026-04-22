import { cookies } from "next/headers";
import { serverRequest, type Asset } from "@/lib/api";
import { NewAssetForm } from "@/components/features/NewAssetForm";

export default async function AssetsPage() {
  const cookieStore = await cookies();
  const token = cookieStore.get("vuln-scanner-token")?.value ?? "";

  let assets: Asset[] = [];
  try {
    assets = await serverRequest<Asset[]>("/scans/assets", token);
  } catch {}

  return (
    <div className="space-y-8 max-w-3xl">
      <h1 className="text-2xl font-bold">Trusted Assets</h1>
      <NewAssetForm />

      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-gray-800 text-gray-400">
            <th className="py-2 text-left">Subnet</th>
            <th className="py-2 text-left">Label</th>
            <th className="py-2 text-left">Added</th>
            <th className="py-2 text-left">Actions</th>
          </tr>
        </thead>
        <tbody>
          {assets.map((a) => (
            <tr key={a.id} className="border-b border-gray-800/50 hover:bg-gray-900/50">
              <td className="py-2 font-mono">{a.subnet}</td>
              <td className="py-2">{a.label || "—"}</td>
              <td className="py-2 text-gray-400">
                {new Date(a.created_at).toLocaleDateString()}
              </td>
              <td className="py-2">
                <a
                  href={`/assets/${a.id}/scan`}
                  className="text-red-500 hover:text-red-400 text-xs font-semibold"
                >
                  Scan now →
                </a>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
