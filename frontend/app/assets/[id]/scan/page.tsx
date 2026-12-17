"use client";

import { use, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowLeft, Play, ShieldAlert } from "lucide-react";
import { api, type Asset } from "@/lib/api";
import { PageHeader, Panel } from "@/components/ui";

export default function TriggerScanPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = use(params);
  const router = useRouter();
  const assetId = Number(id);

  const [asset, setAsset] = useState<Asset | null>(null);
  const [targetIp, setTargetIp] = useState("");
  const [portStart, setPortStart] = useState(1);
  const [portEnd, setPortEnd] = useState(1024);
  const [bannerGrab, setBannerGrab] = useState(true);
  const [status, setStatus] = useState<"idle" | "loading" | "error">("idle");
  const [errMsg, setErrMsg] = useState("");

  useEffect(() => {
    let active = true;
    api.assets
      .get(assetId)
      .then((a) => {
        if (active) setAsset(a);
      })
      .catch(() => {
        if (active) setAsset(null);
      });
    return () => {
      active = false;
    };
  }, [assetId]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setStatus("loading");
    setErrMsg("");
    try {
      const scan = await api.scans.trigger(assetId, {
        target_ip: targetIp,
        port_start: portStart,
        port_end: portEnd,
        banner_grab: bannerGrab,
      });
      router.push(`/scans/${scan.id}`);
    } catch (err) {
      setStatus("error");
      setErrMsg(err instanceof Error ? err.message : "Failed to trigger scan");
    }
  }

  return (
    <div className="space-y-8">
      <Link
        href={`/assets/${assetId}`}
        className="inline-flex items-center gap-1.5 text-sm text-slate-400 hover:text-slate-200"
      >
        <ArrowLeft size={14} aria-hidden /> Back to asset
      </Link>

      <PageHeader
        eyebrow="Authorized assessment"
        title="Trigger Scan"
        subtitle={
          asset
            ? `Target must be inside ${asset.subnet}${asset.label ? ` (${asset.label})` : ""}. Confirm you have written authorization before launching.`
            : "Confirm you own the target or have written authorization before launching."
        }
      />

      <Panel className="max-w-2xl p-6">
        <form onSubmit={submit} className="space-y-5">
          <div>
            <label htmlFor="scan-target" className="mb-1.5 block text-sm text-slate-300">
              Target IP
            </label>
            <input
              id="scan-target"
              type="text"
              required
              placeholder="192.168.1.10"
              value={targetIp}
              onChange={(e) => setTargetIp(e.target.value)}
              className="field font-mono"
            />
            <p className="mt-1.5 text-[11px] text-slate-500">
              Loopback, link-local and reserved ranges are blocked; private targets follow
              ALLOW_PRIVATE_TARGETS and SCAN_ALLOWED_CIDRS.
            </p>
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div>
              <label htmlFor="scan-port-start" className="mb-1.5 block text-sm text-slate-300">
                Port start
              </label>
              <input
                id="scan-port-start"
                type="number"
                min={1}
                max={65535}
                value={portStart}
                onChange={(e) => setPortStart(Number(e.target.value))}
                className="field font-mono"
              />
            </div>
            <div>
              <label htmlFor="scan-port-end" className="mb-1.5 block text-sm text-slate-300">
                Port end
              </label>
              <input
                id="scan-port-end"
                type="number"
                min={1}
                max={65535}
                value={portEnd}
                onChange={(e) => setPortEnd(Number(e.target.value))}
                className="field font-mono"
              />
            </div>
          </div>

          <label className="flex items-start gap-2.5 rounded-lg border border-white/[0.07] bg-white/[0.02] px-3 py-2.5 text-sm text-slate-300">
            <input
              type="checkbox"
              checked={bannerGrab}
              onChange={(e) => setBannerGrab(e.target.checked)}
              className="mt-0.5 accent-cyan-400"
            />
            <span>
              Banner grabbing
              <span className="block text-[11px] text-slate-500">
                Connects to open ports to read service/version banners for CPE matching.
              </span>
            </span>
          </label>

          <div className="flex items-start gap-2 rounded-lg border border-amber-400/20 bg-amber-400/[0.05] px-3 py-2.5 text-xs leading-relaxed text-amber-100/85">
            <ShieldAlert size={14} className="mt-0.5 flex-shrink-0 text-amber-300" aria-hidden />
            TCP SYN scan only (no exploitation, no credentials, no DoS). UDP is not supported.
          </div>

          {status === "error" && (
            <p className="text-sm text-rose-300" role="alert">
              {errMsg}
            </p>
          )}

          <div className="flex flex-wrap gap-3">
            <button type="submit" disabled={status === "loading"} className="btn-primary">
              <Play size={14} aria-hidden />
              {status === "loading" ? "Launching…" : "Launch Scan"}
            </button>
            <button
              type="button"
              onClick={() => router.back()}
              className="btn-secondary"
            >
              Cancel
            </button>
          </div>
        </form>
      </Panel>
    </div>
  );
}
