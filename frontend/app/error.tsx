"use client";

import { useEffect } from "react";
import { AlertTriangle } from "lucide-react";

export default function GlobalError({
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
    <div className="mx-auto flex min-h-[320px] max-w-lg flex-col items-center justify-center gap-4 text-center">
      <span className="flex h-11 w-11 items-center justify-center rounded-xl border border-rose-400/25 bg-rose-400/10 text-rose-300">
        <AlertTriangle size={20} aria-hidden />
      </span>
      <h2 className="text-lg font-semibold text-white">Something went wrong</h2>
      <p className="max-w-sm text-sm text-slate-400">{error.message}</p>
      <button type="button" onClick={reset} className="btn-secondary">
        Try again
      </button>
    </div>
  );
}
