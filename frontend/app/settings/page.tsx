"use client";

import { useState } from "react";
import { QRCodeSVG } from "qrcode.react";
import { api } from "@/lib/api";

type TotpPhase = "idle" | "setup" | "disable";

export default function SettingsPage() {
  const [phase, setPhase] = useState<TotpPhase>("idle");
  const [secret, setSecret] = useState("");
  const [otpauthUri, setOtpauthUri] = useState("");
  const [backupCodes, setBackupCodes] = useState<string[]>([]);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [message, setMessage] = useState<{ text: string; ok: boolean } | null>(null);
  const [loading, setLoading] = useState(false);

  function flash(text: string, ok: boolean) {
    setMessage({ text, ok });
    setTimeout(() => setMessage(null), 5000);
  }

  async function startSetup() {
    if (!password) {
      flash("Enter your current password to enable 2FA", false);
      return;
    }
    setLoading(true);
    try {
      const data = await api.auth.totpSetup(password);
      setSecret(data.secret);
      setOtpauthUri(data.otpauth_uri);
      setBackupCodes(data.backup_codes ?? []);
      setCode("");
      setPassword("");
      setPhase("setup");
    } catch (err) {
      flash(err instanceof Error ? err.message : "Setup failed", false);
    } finally {
      setLoading(false);
    }
  }

  async function verifyCode() {
    if (code.length !== 6) return;
    setLoading(true);
    try {
      await api.auth.totpVerify(code);
      flash("Two-factor authentication enabled. Save your backup codes now.", true);
      setPhase("idle");
      setCode("");
    } catch (err) {
      flash(err instanceof Error ? err.message : "Invalid code", false);
    } finally {
      setLoading(false);
    }
  }

  async function disableTotp() {
    if (code.length !== 6) return;
    setLoading(true);
    try {
      await api.auth.totpDisable(code);
      flash("Two-factor authentication disabled", true);
      setCode("");
      setPhase("idle");
    } catch (err) {
      flash(err instanceof Error ? err.message : "Invalid code", false);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="max-w-lg space-y-8">
      <h1 className="text-2xl font-bold">Settings</h1>

      {message && (
        <p className={`text-sm ${message.ok ? "text-green-400" : "text-red-400"}`} role="status">
          {message.text}
        </p>
      )}

      <section className="rounded-xl border border-gray-800 bg-gray-900 p-6 space-y-4">
        <h2 className="font-semibold text-lg">Two-Factor Authentication (TOTP)</h2>
        <p className="text-sm text-gray-400">
          Use an authenticator app (Google Authenticator, Aegis, etc.) to generate
          one-time codes at login.
        </p>

        {phase === "idle" && (
          <div className="space-y-3">
            <div>
              <label htmlFor="totp-password" className="block text-sm text-gray-400 mb-1">
                Current password
              </label>
              <input
                id="totp-password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-sm focus:outline-none focus:ring-1 focus:ring-red-500"
              />
            </div>
            <div className="flex gap-3">
              <button
                onClick={startSetup}
                disabled={loading || !password}
                className="rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-50 px-4 py-2 text-sm font-semibold transition-colors"
              >
                {loading ? "Checking…" : "Enable / reset 2FA"}
              </button>
              <button
                onClick={() => { setCode(""); setPhase("disable"); }}
                className="rounded-lg border border-gray-700 hover:border-gray-500 px-4 py-2 text-sm transition-colors"
              >
                Disable 2FA
              </button>
            </div>
          </div>
        )}

        {phase === "setup" && (
          <div className="space-y-4">
            <p className="text-sm text-gray-300">
              Scan this QR with your authenticator app, or add the secret/key
              manually. The QR is generated locally in your browser from the
              otpauth URI and is never sent to a third-party service.
            </p>
            <div className="flex flex-wrap items-start gap-4">
              <div className="rounded-lg bg-white p-3">
                <QRCodeSVG
                  value={otpauthUri}
                  size={168}
                  bgColor="#ffffff"
                  fgColor="#09090b"
                  title="2FA QR"
                />
              </div>
              <div className="min-w-0 flex-1 rounded-lg bg-gray-950 border border-gray-700 p-4 space-y-2">
                <p className="text-xs text-gray-400 uppercase tracking-wider">Secret key</p>
                <p className="font-mono text-sm tracking-widest break-all">{secret}</p>
                <p className="text-xs text-gray-500 break-all font-mono">{otpauthUri}</p>
              </div>
            </div>

            {backupCodes.length > 0 && (
              <div className="rounded-lg border border-yellow-800 bg-yellow-950/40 p-4 space-y-2">
                <p className="text-xs uppercase tracking-wider text-yellow-300">
                  Backup codes — save them now, shown only once
                </p>
                <div className="grid grid-cols-2 gap-2 font-mono text-sm text-yellow-100">
                  {backupCodes.map((c) => (
                    <span key={c}>{c}</span>
                  ))}
                </div>
                <p className="text-xs text-yellow-200/70">
                  Each code works once if you lose your authenticator.
                </p>
              </div>
            )}

            <div className="flex gap-2">
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                placeholder="000000"
                aria-label="6-digit authenticator code"
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
                className="w-32 rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-sm tracking-widest focus:outline-none focus:ring-1 focus:ring-red-500"
              />
              <button
                onClick={verifyCode}
                disabled={loading || code.length !== 6}
                className="rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-50 px-4 py-2 text-sm font-semibold transition-colors"
              >
                Verify & enable
              </button>
              <button
                onClick={() => { setPhase("idle"); setPassword(""); setBackupCodes([]); }}
                className="rounded-lg border border-gray-700 hover:border-gray-500 px-3 py-2 text-sm transition-colors"
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {phase === "disable" && (
          <div className="space-y-4">
            <p className="text-sm text-gray-300">
              Enter your current 6-digit authenticator code to disable 2FA.
            </p>
            <div className="flex gap-2">
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                placeholder="000000"
                autoFocus
                aria-label="6-digit authenticator code"
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
                className="w-32 rounded-lg border border-gray-700 bg-gray-950 px-3 py-2 text-sm tracking-widest focus:outline-none focus:ring-1 focus:ring-red-500"
              />
              <button
                onClick={disableTotp}
                disabled={loading || code.length !== 6}
                className="rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-50 px-4 py-2 text-sm font-semibold transition-colors"
              >
                Confirm disable
              </button>
              <button
                onClick={() => setPhase("idle")}
                className="rounded-lg border border-gray-700 hover:border-gray-500 px-3 py-2 text-sm transition-colors"
              >
                Cancel
              </button>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
