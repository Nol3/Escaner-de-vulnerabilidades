"use client";

import { useEffect } from "react";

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
    <div className="flex flex-col items-center justify-center min-h-[300px] space-y-4 text-center">
      <h2 className="text-lg font-semibold text-red-400">Something went wrong</h2>
      <p className="text-sm text-gray-400 max-w-sm">{error.message}</p>
      <button
        onClick={reset}
        className="px-4 py-2 text-sm bg-gray-800 hover:bg-gray-700 rounded-lg transition-colors"
      >
        Try again
      </button>
    </div>
  );
}
