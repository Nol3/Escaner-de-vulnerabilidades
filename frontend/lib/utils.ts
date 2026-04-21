import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function severityColor(sev: string) {
  return (
    {
      CRITICAL: "bg-red-600 text-white",
      HIGH:     "bg-orange-500 text-white",
      MEDIUM:   "bg-yellow-400 text-black",
      LOW:      "bg-blue-400 text-white",
    }[sev] ?? "bg-gray-400 text-white"
  );
}
