"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { LayoutDashboard, Radar, ShieldCheck, FileSearch, Settings } from "lucide-react";

const LINKS = [
  { href: "/", label: "Dashboard", icon: LayoutDashboard },
  { href: "/assets", label: "Assets", icon: Radar },
  { href: "/scans", label: "Scans", icon: FileSearch },
];

export function Nav() {
  const pathname = usePathname();
  const isActive = (href: string) =>
    href === "/" ? pathname === "/" : pathname.startsWith(href);

  return (
    <header className="sticky top-0 z-30 border-b border-white/[0.07] bg-[#050914]/85 backdrop-blur-xl">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3 md:px-8">
        <Link href="/" className="flex items-center gap-2.5 pr-2">
          <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-400/25 bg-cyan-400/10 text-cyan-300">
            <ShieldCheck size={17} aria-hidden />
          </span>
          <span className="text-base font-semibold tracking-tight text-white">
            Vuln<span className="text-gradient">Scanner</span>
          </span>
        </Link>

        <nav aria-label="Primary" className="flex items-center gap-1 overflow-x-auto">
          {LINKS.map(({ href, label, icon: Icon }) => {
            const active = isActive(href);
            return (
              <Link
                key={href}
                href={href}
                aria-current={active ? "page" : undefined}
                className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-sm transition-colors ${
                  active
                    ? "border-white/10 bg-white/[0.06] text-white"
                    : "border-transparent text-slate-400 hover:bg-white/[0.035] hover:text-slate-100"
                }`}
              >
                <Icon size={14} aria-hidden />
                {label}
              </Link>
            );
          })}
        </nav>

        <div className="ml-auto flex items-center gap-2">
          <Link
            href="/settings"
            aria-current={isActive("/settings") ? "page" : undefined}
            className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-sm transition-colors ${
              isActive("/settings")
                ? "border-white/10 bg-white/[0.06] text-white"
                : "border-transparent text-slate-400 hover:bg-white/[0.035] hover:text-slate-100"
            }`}
          >
            <Settings size={14} aria-hidden />
            Settings
          </Link>
        </div>
      </div>
    </header>
  );
}
