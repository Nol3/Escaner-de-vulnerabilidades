"use client";

import { useEffect } from "react";
import Link from "next/link";
import { AlertTriangle, ArrowLeft, RotateCw } from "lucide-react";

export default function AssetsError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error(error);
  }, [error]);

  return (
    <div className="mx-auto max-w-lg space-y-4 py-16 text-center">
      <span className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl border border-rose-400/25 bg-rose-400/10 text-rose-300">
        <AlertTriangle size={20} aria-hidden />
      </span>
      <h2 className="text-lg font-semibold text-white">Failed to load assets</h2>
      <p className="text-sm text-slate-400">{error.message}</p>
      <div className="flex justify-center gap-3">
        <button type="button" onClick={reset} className="btn-primary">
          <RotateCw size={14} aria-hidden /> Retry
        </button>
        <Link href="/" className="btn-secondary">
          <ArrowLeft size={14} aria-hidden /> Dashboard
        </Link>
      </div>
    </div>
  );
}
