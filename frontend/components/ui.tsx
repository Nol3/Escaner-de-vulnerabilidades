"use client";

import type { ReactNode } from "react";
import Link from "next/link";
import { AlertTriangle, ArrowRight, Loader2, RotateCw } from "lucide-react";

export function PageHeader({
  eyebrow,
  title,
  subtitle,
  actions,
}: {
  eyebrow?: string;
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        {eyebrow && (
          <p className="mb-2 font-mono text-[10px] uppercase tracking-[0.22em] text-cyan-300/80">
            {eyebrow}
          </p>
        )}
        <h1 className="text-2xl font-bold tracking-tight text-white md:text-3xl">{title}</h1>
        {subtitle && (
          <p className="mt-2 max-w-2xl text-sm leading-relaxed text-slate-400">{subtitle}</p>
        )}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Panel({
  children,
  className = "",
}: {
  children: ReactNode;
  className?: string;
}) {
  return <section className={`panel ${className}`}>{children}</section>;
}

const STATUS_STYLES: Record<string, string> = {
  done: "border-emerald-400/25 bg-emerald-400/10 text-emerald-300",
  running: "border-amber-400/30 bg-amber-400/10 text-amber-200",
  pending: "border-slate-400/20 bg-slate-400/10 text-slate-300",
  failed: "border-rose-400/30 bg-rose-400/10 text-rose-300",
};

export function StatusPill({ status }: { status: string }) {
  const style = STATUS_STYLES[status] ?? STATUS_STYLES.pending;
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider ${style}`}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" aria-hidden />
      {status}
    </span>
  );
}

const SEVERITY_STYLES: Record<string, string> = {
  CRITICAL: "border-rose-400/30 bg-rose-400/10 text-rose-300",
  HIGH: "border-orange-400/30 bg-orange-400/10 text-orange-300",
  MEDIUM: "border-amber-400/30 bg-amber-400/10 text-amber-200",
  LOW: "border-sky-400/30 bg-sky-400/10 text-sky-300",
  NONE: "border-slate-400/20 bg-slate-400/10 text-slate-400",
};

export function SeverityBadge({ severity }: { severity: string }) {
  const style = SEVERITY_STYLES[severity] ?? SEVERITY_STYLES.NONE;
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider ${style}`}
    >
      {severity}
    </span>
  );
}

export function EmptyState({
  title,
  children,
  actionHref,
  actionLabel,
}: {
  title: string;
  children?: ReactNode;
  actionHref?: string;
  actionLabel?: string;
}) {
  return (
    <div className="rounded-xl border border-dashed border-white/10 bg-white/[0.015] px-5 py-10 text-center">
      <p className="text-sm font-medium text-slate-200">{title}</p>
      {children && <p className="mx-auto mt-1.5 max-w-md text-xs leading-relaxed text-slate-400">{children}</p>}
      {actionHref && actionLabel && (
        <Link href={actionHref} className="btn-secondary mt-5 text-xs">
          {actionLabel} <ArrowRight size={13} aria-hidden />
        </Link>
      )}
    </div>
  );
}

export function ErrorPanel({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      className="rounded-xl border border-rose-400/25 bg-rose-400/[0.06] px-4 py-3 text-sm text-rose-200"
    >
      <div className="flex flex-wrap items-center gap-3">
        <AlertTriangle size={15} className="flex-shrink-0 text-rose-300" aria-hidden />
        <span className="min-w-0 flex-1 break-words">{message}</span>
        {onRetry && (
          <button type="button" onClick={onRetry} className="btn-secondary !py-1.5 text-xs">
            <RotateCw size={12} aria-hidden /> Retry
          </button>
        )}
      </div>
    </div>
  );
}

export function LoadingBlock({ label = "Loading…" }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 text-sm text-slate-400" role="status">
      <Loader2 size={15} className="animate-spin text-cyan-300" aria-hidden />
      {label}
    </div>
  );
}

export function SkeletonCards({ count = 4 }: { count?: number }) {
  return (
    <div className="grid grid-cols-2 gap-4 lg:grid-cols-4" aria-hidden>
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} className="skeleton h-28" />
      ))}
    </div>
  );
}
