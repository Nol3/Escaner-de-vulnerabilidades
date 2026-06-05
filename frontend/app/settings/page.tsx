"use client";

import { useState } from "react";
import { api } from "@/lib/api";

type TotpPhase = "idle" | "setup" | "verify" | "disable";

export default function SettingsPage() {
  const [phase, setPhase] = useState<TotpPhase>("idle");
  const [secret, setSecret] = useState("");
  const [otpauthUri, setOtpauthUri] = useState("");
  const [code, setCode] = useState("");
  const [message, setMessage] = useState<{ text: string; ok: boolean } | null>(null);
  const [loading, setLoading] = useState(false);

  function flash(text: string, ok: boolean) {
    setMessage({ text, ok });
    setTimeout(() => setMessage(null), 4000);
  }

  async function startSetup() {
    setLoading(true);
    try {
      const data = await api.auth.totpSetup();
      setSecret(data.secret);
      setOtpauthUri(data.otpauth_uri);
      setCode("");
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
      flash("Two-factor authentication enabled", true);
      setPhase("idle");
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
        <p className={`text-sm ${message.ok ? "text-green-400" : "text-red-400"}`}>
          {message.text}
        </p>
      )}

      <section className="rounded-xl border border-gray-800 bg-gray-900 p-6 space-y-4">
        <h2 className="font-semibold text-lg">Two-Factor Authentication (TOTP)</h2>
        <p className="text-sm text-gray-400">
          Use an authenticator app (Google Authenticator, Authy, etc.) to generate
          one-time codes at login.
        </p>

        {phase === "idle" && (
          <div className="flex gap-3">
            <button
              onClick={startSetup}
              disabled={loading}
              className="rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-50 px-4 py-2 text-sm font-semibold transition-colors"
            >
              Enable 2FA
            </button>
            <button
              onClick={() => { setCode(""); setPhase("disable"); }}
              className="rounded-lg border border-gray-700 hover:border-gray-500 px-4 py-2 text-sm transition-colors"
            >
              Disable 2FA
            </button>
          </div>
        )}

        {phase === "setup" && (
          <div className="space-y-4">
            <p className="text-sm text-gray-300">
              Scan the QR code or enter the secret manually in your authenticator app,
              then enter the 6-digit code below to confirm.
            </p>
            {/* QR via otpauth URI — rendered as a link for now */}
            <div className="rounded-lg bg-gray-950 border border-gray-700 p-4 space-y-2">
              <p className="text-xs text-gray-400 uppercase tracking-wider">Secret key</p>
              <p className="font-mono text-sm tracking-widest break-all">{secret}</p>
              <a
                href={`https://api.qrserver.com/v1/create-qr-code/?size=200x200&data=${encodeURIComponent(otpauthUri)}`}
                target="_blank"
                rel="noopener noreferrer"
                className="text-xs text-blue-400 hover:underline"
              >
                Open QR code →
              </a>
            </div>
            <div className="flex gap-2">
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                placeholder="000000"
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
                onClick={() => setPhase("idle")}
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
