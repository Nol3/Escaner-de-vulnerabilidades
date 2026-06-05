"use client";

import { useEffect } from "react";
import Link from "next/link";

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
    <div className="space-y-4">
      <h2 className="text-lg font-semibold text-red-400">Failed to load assets</h2>
      <p className="text-sm text-gray-400">{error.message}</p>
      <div className="flex gap-4">
        <button
          onClick={reset}
          className="px-3 py-1.5 text-sm bg-gray-800 hover:bg-gray-700 rounded-lg transition-colors"
        >
          Retry
        </button>
        <Link href="/" className="text-sm text-gray-500 hover:text-gray-300 self-center">
          ← Dashboard
        </Link>
      </div>
    </div>
  );
}
