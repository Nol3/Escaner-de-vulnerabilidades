"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { ArrowRight, KeyRound, ShieldCheck } from "lucide-react";
import { api } from "@/lib/api";

export default function LoginPage() {
  const router = useRouter();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [backupCode, setBackupCode] = useState("");
  const [needTotp, setNeedTotp] = useState(false);
  const [useBackup, setUseBackup] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError("");

    try {
      // Tokens are set as httpOnly cookies by the API; nothing is stored in JS.
      await api.auth.login(
        username,
        password,
        needTotp && !useBackup ? totpCode : undefined,
        needTotp && useBackup ? backupCode : undefined,
      );
      router.replace("/");
      router.refresh();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Login failed";
      if (msg.includes("TOTP") && !needTotp) {
        setNeedTotp(true);
        setError("Two-factor code required");
      } else {
        setError(msg);
      }
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="relative mx-auto flex min-h-[calc(100vh-220px)] max-w-5xl items-center justify-center py-6">
      <div className="grid w-full overflow-hidden rounded-2xl border border-white/[0.08] bg-white/[0.025] shadow-2xl shadow-black/40 md:grid-cols-[1.1fr_0.9fr]">
        <div className="relative hidden flex-col justify-between border-r border-white/[0.07] bg-gradient-to-br from-blue-600/[0.12] via-transparent to-cyan-400/[0.06] p-9 md:flex">
          <div>
            <span className="inline-flex items-center gap-2 rounded-full border border-cyan-400/25 bg-cyan-400/10 px-3 py-1 font-mono text-[10px] uppercase tracking-[0.2em] text-cyan-200">
              <ShieldCheck size={13} aria-hidden /> Authorized assessment workbench
            </span>
            <h1 className="mt-6 text-4xl font-bold leading-tight tracking-tight text-white">
              Vuln<span className="text-gradient">Scanner</span>
            </h1>
            <p className="mt-4 max-w-sm text-sm leading-relaxed text-slate-400">
              Raw-socket port discovery, CPE-first CVE matching and explainable prioritization with
              EPSS, CISA KEV and match confidence.
            </p>
          </div>
          <ul className="space-y-2.5 text-xs text-slate-400">
            <li className="flex items-center gap-2">
              <span className="h-1.5 w-1.5 rounded-full bg-cyan-300" aria-hidden /> Scope-bound scans
              (asset CIDR + allowlist)
            </li>
            <li className="flex items-center gap-2">
              <span className="h-1.5 w-1.5 rounded-full bg-cyan-300" aria-hidden /> Every finding
              explains why it ranks where it does
            </li>
            <li className="flex items-center gap-2">
              <span className="h-1.5 w-1.5 rounded-full bg-cyan-300" aria-hidden /> httpOnly session
              cookies + TOTP available
            </li>
          </ul>
        </div>

        <div className="p-7 md:p-9">
          <div className="mb-6 flex items-center gap-2 text-sm font-semibold text-white md:hidden">
            <ShieldCheck size={17} className="text-cyan-300" aria-hidden /> VulnScanner
          </div>
          <h2 className="text-xl font-semibold text-white">Sign in</h2>
          <p className="mt-1 text-sm text-slate-400">
            Use your operator account to access authorized assessments.
          </p>

          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            <div>
              <label htmlFor="login-username" className="mb-1.5 block text-sm text-slate-300">
                Username
              </label>
              <input
                id="login-username"
                type="text"
                required
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="field"
              />
            </div>

            <div>
              <label htmlFor="login-password" className="mb-1.5 block text-sm text-slate-300">
                Password
              </label>
              <input
                id="login-password"
                type="password"
                required
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="field"
              />
            </div>

            {needTotp && !useBackup && (
              <div>
                <label htmlFor="login-totp" className="mb-1.5 block text-sm text-slate-300">
                  Authenticator code
                </label>
                <input
                  id="login-totp"
                  type="text"
                  inputMode="numeric"
                  pattern="[0-9]{6}"
                  maxLength={6}
                  autoComplete="one-time-code"
                  autoFocus
                  required
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ""))}
                  placeholder="000000"
                  className="field font-mono tracking-[0.3em]"
                />
              </div>
            )}

            {needTotp && useBackup && (
              <div>
                <label htmlFor="login-backup" className="mb-1.5 block text-sm text-slate-300">
                  Backup code
                </label>
                <input
                  id="login-backup"
                  type="text"
                  autoComplete="one-time-code"
                  autoFocus
                  required
                  maxLength={16}
                  value={backupCode}
                  onChange={(e) =>
                    setBackupCode(e.target.value.toUpperCase().replace(/\s/g, ""))
                  }
                  placeholder="ABCDE12345"
                  className="field font-mono tracking-[0.2em]"
                />
              </div>
            )}

            {needTotp && (
              <button
                type="button"
                onClick={() => {
                  setUseBackup((v) => !v);
                  setError("");
                }}
                className="inline-flex items-center gap-1.5 text-xs text-cyan-300 hover:text-cyan-200"
              >
                <KeyRound size={12} aria-hidden />
                {useBackup ? "Use authenticator code instead" : "Use a backup code instead"}
              </button>
            )}

            {error && (
              <p className="rounded-lg border border-rose-400/25 bg-rose-400/[0.07] px-3 py-2 text-sm text-rose-200" role="alert">
                {error}
              </p>
            )}

            <button
              type="submit"
              disabled={loading}
              className="btn-primary w-full"
            >
              {loading ? "Signing in…" : needTotp ? "Verify & sign in" : "Sign in"}
              {!loading && <ArrowRight size={14} aria-hidden />}
            </button>
          </form>

          <p className="mt-5 text-[11px] leading-relaxed text-slate-500">
            Sessions are stored in httpOnly cookies. Only scan systems you own or have written
            authorization to test.
          </p>
        </div>
      </div>
    </div>
  );
}
