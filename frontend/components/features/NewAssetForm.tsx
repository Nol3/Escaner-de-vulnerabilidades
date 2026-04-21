"use client";

import { useState } from "react";
import { api } from "@/lib/api";

export function NewAssetForm() {
  const [subnet, setSubnet] = useState("");
  const [label,  setLabel]  = useState("");
  const [status, setStatus] = useState<"idle" | "loading" | "ok" | "error">("idle");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setStatus("loading");
    try {
      await api.assets.create({ subnet, label });
      setStatus("ok");
      setSubnet("");
      setLabel("");
      // Next.js ISR revalidation triggers on next visit
    } catch {
      setStatus("error");
    }
  }

  return (
    <form onSubmit={submit} className="flex gap-3 flex-wrap">
      <input
        className="flex-1 min-w-48 rounded-lg border border-gray-700 bg-gray-900 px-3 py-2 text-sm placeholder:text-gray-500 focus:outline-none focus:ring-1 focus:ring-red-500"
        placeholder="192.168.1.0/24"
        value={subnet}
        onChange={(e) => setSubnet(e.target.value)}
        required
      />
      <input
        className="flex-1 min-w-36 rounded-lg border border-gray-700 bg-gray-900 px-3 py-2 text-sm placeholder:text-gray-500 focus:outline-none focus:ring-1 focus:ring-red-500"
        placeholder="Label (optional)"
        value={label}
        onChange={(e) => setLabel(e.target.value)}
      />
      <button
        type="submit"
        disabled={status === "loading"}
        className="rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-50 px-4 py-2 text-sm font-semibold transition-colors"
      >
        {status === "loading" ? "Adding…" : "Add Asset"}
      </button>
      {status === "ok"    && <span className="text-green-400 text-sm self-center">Added ✓</span>}
      {status === "error" && <span className="text-red-400 text-sm self-center">Failed</span>}
    </form>
  );
}
