import type { Metadata } from "next";
import "./globals.css";
import { Nav } from "@/components/Nav";
import { LogoutButton } from "@/components/LogoutButton";

export const metadata: Metadata = {
  title: {
    default: "VulnScanner — Authorized Security Assessment",
    template: "%s · VulnScanner",
  },
  description:
    "Authorized network assessment workbench: raw-socket port scan, CVE prioritization with EPSS/KEV and explainable findings.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">
        <div className="pointer-events-none fixed inset-x-0 top-0 -z-10 h-[520px] grid-bg" aria-hidden />
        <Nav />
        <main className="mx-auto w-full max-w-7xl px-4 py-8 md:px-8 md:py-10">
          <div className="mb-8 flex items-center justify-between gap-3 border-b border-white/[0.06] pb-4">
            <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-slate-500">
              Authorized security assessment · lab &amp; owned assets only
            </p>
            <LogoutButton />
          </div>
          {children}
        </main>
      </body>
    </html>
  );
}
