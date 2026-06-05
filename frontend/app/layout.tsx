import type { Metadata } from "next";
import "./globals.css";
import { LogoutButton } from "@/components/LogoutButton";

export const metadata: Metadata = {
  title: "Vuln Scanner",
  description: "Network vulnerability scanner dashboard",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-gray-950 text-gray-100 antialiased">
        <nav className="border-b border-gray-800 bg-gray-900 px-6 py-3 flex items-center gap-6">
          <span className="font-bold text-red-500 text-lg">VulnScanner</span>
          <a href="/" className="text-sm hover:text-white transition-colors">Dashboard</a>
          <a href="/assets" className="text-sm hover:text-white transition-colors">Assets</a>
          <a href="/scans" className="text-sm hover:text-white transition-colors">Scans</a>
          <div className="ml-auto flex items-center gap-4">
            <a href="/settings" className="text-sm text-gray-400 hover:text-white transition-colors">Settings</a>
            <LogoutButton />
          </div>
        </nav>
        <main className="p-6">{children}</main>
      </body>
    </html>
  );
}
