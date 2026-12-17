"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Trash2 } from "lucide-react";
import { api } from "@/lib/api";

export function DeleteAssetButton({
  assetId,
  onDeleted,
}: {
  assetId: number;
  onDeleted?: () => void;
}) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");

  async function handleDelete() {
    if (!confirm("Delete this asset? Scan history will be preserved.")) return;
    setPending(true);
    setError("");
    try {
      await api.assets.delete(assetId);
      onDeleted?.();
      router.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Delete failed");
    } finally {
      setPending(false);
    }
  }

  return (
    <span className="inline-flex items-center gap-1">
      <button
        type="button"
        onClick={handleDelete}
        disabled={pending}
        title={error || "Delete asset"}
        aria-label="Delete asset"
        className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-slate-500 transition-colors hover:bg-rose-400/10 hover:text-rose-300 disabled:opacity-40"
      >
        <Trash2 size={12} aria-hidden />
        {pending ? "…" : "Delete"}
      </button>
      {error && (
        <span className="text-[10px] text-rose-300" role="alert">
          {error}
        </span>
      )}
    </span>
  );
}
