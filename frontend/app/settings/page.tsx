"use client";

import { useState } from "react";
import { KeyRound, ShieldCheck, Smartphone } from "lucide-react";
import { QRCodeSVG } from "qrcode.react";
import { api } from "@/lib/api";
import { PageHeader, Panel } from "@/components/ui";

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
    <div className="space-y-8">
      <PageHeader
        eyebrow="Account security"
        title="Settings"
        subtitle="Protect operator sessions with TOTP and one-time backup codes. Sessions stay in httpOnly cookies."
      />

      {message && (
        <p
          className={`rounded-xl border px-4 py-3 text-sm ${
            message.ok
              ? "border-emerald-400/25 bg-emerald-400/[0.06] text-emerald-200"
              : "border-rose-400/25 bg-rose-400/[0.06] text-rose-200"
          }`}
          role="status"
        >
          {message.text}
        </p>
      )}

      <Panel className="max-w-2xl p-6">
        <div className="flex items-start gap-3">
          <span className="flex h-9 w-9 flex-shrink-0 items-center justify-center rounded-lg border border-cyan-400/25 bg-cyan-400/10 text-cyan-300">
            <ShieldCheck size={17} aria-hidden />
          </span>
          <div>
            <h2 className="text-lg font-semibold text-white">Two-Factor Authentication (TOTP)</h2>
            <p className="mt-1 text-sm text-slate-400">
              Use an authenticator app (Aegis, Google Authenticator, 1Password…) to generate
              one-time codes at login.
            </p>
          </div>
        </div>

        {phase === "idle" && (
          <div className="mt-6 space-y-4">
            <div className="max-w-sm">
              <label htmlFor="totp-password" className="mb-1.5 block text-sm text-slate-300">
                Current password
              </label>
              <input
                id="totp-password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="field"
              />
            </div>
            <div className="flex flex-wrap gap-3">
              <button
                onClick={startSetup}
                disabled={loading || !password}
                className="btn-primary"
              >
                <Smartphone size={14} aria-hidden />
                {loading ? "Checking…" : "Enable / reset 2FA"}
              </button>
              <button
                onClick={() => {
                  setCode("");
                  setPhase("disable");
                }}
                className="btn-secondary"
              >
                Disable 2FA
              </button>
            </div>
          </div>
        )}

        {phase === "setup" && (
          <div className="mt-6 space-y-5">
            <p className="text-sm leading-relaxed text-slate-300">
              Scan this QR with your authenticator app, or add the secret manually. The QR is
              generated locally in your browser from the otpauth URI and is never sent to a
              third-party service.
            </p>
            <div className="flex flex-wrap items-start gap-4">
              <div className="rounded-xl bg-white p-3">
                <QRCodeSVG
                  value={otpauthUri}
                  size={168}
                  bgColor="#ffffff"
                  fgColor="#09090b"
                  title="2FA QR"
                />
              </div>
              <div className="min-w-0 flex-1 space-y-2 rounded-xl border border-white/[0.08] bg-black/30 p-4">
                <p className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                  Secret key
                </p>
                <p className="break-all font-mono text-sm tracking-widest text-slate-100">
                  {secret}
                </p>
                <p className="break-all font-mono text-[10px] text-slate-500">{otpauthUri}</p>
              </div>
            </div>

            {backupCodes.length > 0 && (
              <div className="space-y-2 rounded-xl border border-amber-400/25 bg-amber-400/[0.06] p-4">
                <p className="font-mono text-[10px] uppercase tracking-wider text-amber-200">
                  Backup codes — save them now, shown only once
                </p>
                <div className="grid grid-cols-2 gap-2 font-mono text-sm text-amber-100">
                  {backupCodes.map((c) => (
                    <span key={c}>{c}</span>
                  ))}
                </div>
                <p className="text-xs text-amber-100/70">
                  Each code works once if you lose your authenticator.
                </p>
              </div>
            )}

            <div className="flex flex-wrap items-end gap-2">
              <div>
                <label htmlFor="totp-code-setup" className="mb-1.5 block text-xs text-slate-400">
                  6-digit code
                </label>
                <input
                  id="totp-code-setup"
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  placeholder="000000"
                  value={code}
                  onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
                  className="field w-36 font-mono tracking-[0.3em]"
                />
              </div>
              <button
                onClick={verifyCode}
                disabled={loading || code.length !== 6}
                className="btn-primary"
              >
                Verify &amp; enable
              </button>
              <button
                onClick={() => {
                  setPhase("idle");
                  setPassword("");
                  setBackupCodes([]);
                }}
                className="btn-secondary"
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {phase === "disable" && (
          <div className="mt-6 space-y-4">
            <p className="text-sm text-slate-300">
              Enter your current 6-digit authenticator code to disable 2FA.
            </p>
            <div className="flex flex-wrap items-end gap-2">
              <div>
                <label htmlFor="totp-code-disable" className="mb-1.5 block text-xs text-slate-400">
                  6-digit code
                </label>
                <input
                  id="totp-code-disable"
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  placeholder="000000"
                  autoFocus
                  value={code}
                  onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
                  className="field w-36 font-mono tracking-[0.3em]"
                />
              </div>
              <button
                onClick={disableTotp}
                disabled={loading || code.length !== 6}
                className="btn-danger"
              >
                <KeyRound size={14} aria-hidden /> Confirm disable
              </button>
              <button onClick={() => setPhase("idle")} className="btn-secondary">
                Cancel
              </button>
            </div>
          </div>
        )}
      </Panel>
    </div>
  );
}
