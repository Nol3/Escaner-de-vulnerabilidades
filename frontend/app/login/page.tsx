"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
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
    <div className="min-h-screen flex items-center justify-center">
      <div className="w-full max-w-sm space-y-6">
        <h1 className="text-2xl font-bold text-center">
          <span className="text-red-500">Vuln</span>Scanner
        </h1>

        <form
          onSubmit={handleSubmit}
          className="space-y-4 bg-gray-900 p-6 rounded-xl border border-gray-800"
        >
          <div>
            <label htmlFor="login-username" className="block text-sm text-gray-400 mb-1">
              Username
            </label>
            <input
              id="login-username"
              type="text"
              required
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-sm focus:outline-none focus:ring-1 focus:ring-red-500"
            />
          </div>

          <div>
            <label htmlFor="login-password" className="block text-sm text-gray-400 mb-1">
              Password
            </label>
            <input
              id="login-password"
              type="password"
              required
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-sm focus:outline-none focus:ring-1 focus:ring-red-500"
            />
          </div>

          {needTotp && !useBackup && (
            <div>
              <label htmlFor="login-totp" className="block text-sm text-gray-400 mb-1">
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
                className="w-full rounded-lg border border-yellow-700 bg-gray-950 px-3 py-2 text-sm tracking-widest focus:outline-none focus:ring-1 focus:ring-yellow-500"
              />
            </div>
          )}

          {needTotp && useBackup && (
            <div>
              <label htmlFor="login-backup" className="block text-sm text-gray-400 mb-1">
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
                onChange={(e) => setBackupCode(e.target.value.toUpperCase().replace(/\s/g, ""))}
                placeholder="ABCDE12345"
                className="w-full rounded-lg border border-yellow-700 bg-gray-950 px-3 py-2 text-sm font-mono tracking-widest focus:outline-none focus:ring-1 focus:ring-yellow-500"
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
              className="text-xs text-blue-400 hover:underline"
            >
              {useBackup ? "Use authenticator code instead" : "Use a backup code instead"}
            </button>
          )}

          {error && <p className="text-red-400 text-sm" role="alert">{error}</p>}

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-50 py-2 text-sm font-semibold transition-colors"
          >
            {loading ? "Signing in…" : needTotp ? "Verify & sign in" : "Sign in"}
          </button>
        </form>
      </div>
    </div>
  );
}
