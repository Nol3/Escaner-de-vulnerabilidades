"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { api } from "@/lib/api";

export function DeleteAssetButton({ assetId }: { assetId: number }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);

  async function handleDelete() {
    if (!confirm("Delete this asset? Scan history will be preserved.")) return;
    setPending(true);
    try {
      await api.assets.delete(assetId);
      router.refresh();
    } catch (e) {
      alert(e instanceof Error ? e.message : "Delete failed");
    } finally {
      setPending(false);
    }
  }

  return (
    <button
      onClick={handleDelete}
      disabled={pending}
      className="text-gray-500 hover:text-red-400 text-xs disabled:opacity-40 transition-colors"
    >
      {pending ? "…" : "Delete"}
    </button>
  );
}
