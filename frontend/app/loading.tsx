import { SkeletonCards } from "@/components/ui";

export default function Loading() {
  return (
    <div className="space-y-8" role="status" aria-label="Loading dashboard">
      <div className="space-y-3">
        <div className="skeleton h-3 w-32" />
        <div className="skeleton h-9 w-80 max-w-full" />
        <div className="skeleton h-4 w-full max-w-2xl" />
      </div>
      <SkeletonCards />
      <div className="grid gap-6 lg:grid-cols-[1.35fr_1fr]">
        <div className="skeleton h-80" />
        <div className="skeleton h-80" />
      </div>
    </div>
  );
}
