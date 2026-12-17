"use client";

import { useState } from "react";
import { Plus } from "lucide-react";
import { api } from "@/lib/api";

export function NewAssetForm({ onCreated }: { onCreated?: () => void }) {
  const [subnet, setSubnet] = useState("");
  const [label, setLabel] = useState("");
  const [status, setStatus] = useState<"idle" | "loading" | "ok" | "error">("idle");
  const [error, setError] = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setStatus("loading");
    setError("");
    try {
      await api.assets.create({ subnet, label: label || undefined });
      setStatus("ok");
      setSubnet("");
      setLabel("");
      onCreated?.();
    } catch (err) {
      setStatus("error");
      setError(err instanceof Error ? err.message : "Failed to add asset");
    }
  }

  return (
    <form onSubmit={submit} className="space-y-3">
      <div className="flex flex-wrap gap-3">
        <div className="min-w-52 flex-1">
          <label htmlFor="new-asset-subnet" className="sr-only">
            Subnet or IP
          </label>
          <input
            id="new-asset-subnet"
            className="field font-mono"
            placeholder="192.168.1.0/24"
            value={subnet}
            onChange={(e) => setSubnet(e.target.value)}
            required
          />
        </div>
        <div className="min-w-40 flex-1">
          <label htmlFor="new-asset-label" className="sr-only">
            Label (optional)
          </label>
          <input
            id="new-asset-label"
            className="field"
            placeholder="Label (optional)"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
          />
        </div>
        <button type="submit" disabled={status === "loading"} className="btn-primary">
          <Plus size={15} aria-hidden />
          {status === "loading" ? "Adding…" : "Add Asset"}
        </button>
      </div>
      {status === "ok" && (
        <p className="text-xs text-emerald-300" role="status">
          Asset added to the authorized scope.
        </p>
      )}
      {status === "error" && (
        <p className="text-xs text-rose-300" role="alert">
          {error}
        </p>
      )}
    </form>
  );
}
