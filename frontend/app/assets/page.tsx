import { cookies } from "next/headers";
import { serverRequest, type Asset } from "@/lib/api";
import { ACCESS_COOKIE_NAME } from "@/lib/auth";
import { NewAssetForm } from "@/components/features/NewAssetForm";
import { DeleteAssetButton } from "@/components/features/DeleteAssetButton";

export default async function AssetsPage() {
  const cookieStore = await cookies();
  const token = cookieStore.get(ACCESS_COOKIE_NAME)?.value ?? "";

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
            <th className="py-2 text-left">Last scan</th>
            <th className="py-2 text-left">Vulns</th>
            <th className="py-2 text-left">Actions</th>
          </tr>
        </thead>
        <tbody>
          {assets.map((a) => (
            <tr key={a.id} className="border-b border-gray-800/50 hover:bg-gray-900/50">
              <td className="py-2 font-mono">
                <a
                  href={`/assets/${a.id}`}
                  className="text-blue-400 hover:underline"
                >
                  {a.subnet}
                </a>
              </td>
              <td className="py-2">{a.label || a.subnet}</td>
              <td className="py-2 text-gray-400 text-xs">
                {a.last_scanned_at
                  ? new Date(a.last_scanned_at).toLocaleDateString()
                  : "Never"}
              </td>
              <td className="py-2">
                {a.vulnerability_count > 0 ? (
                  <span className="text-xs px-2 py-0.5 rounded-full bg-red-900 text-red-200 font-semibold">
                    {a.vulnerability_count}
                  </span>
                ) : (
                  <span className="text-gray-600 text-xs">—</span>
                )}
              </td>
              <td className="py-2 space-x-3">
                <a
                  href={`/assets/${a.id}`}
                  className="text-blue-400 hover:text-blue-300 text-xs"
                >
                  Details →
                </a>
                <a
                  href={`/assets/${a.id}/scan`}
                  className="text-red-500 hover:text-red-400 text-xs font-semibold"
                >
                  Scan now →
                </a>
                <DeleteAssetButton assetId={a.id} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
