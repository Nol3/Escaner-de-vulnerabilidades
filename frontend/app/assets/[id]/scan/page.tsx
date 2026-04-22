"use client";

import { use, useState } from "react";
import { useRouter } from "next/navigation";
import { api } from "@/lib/api";

export default function TriggerScanPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = use(params);
  const router = useRouter();
  const assetId = Number(id);

  const [targetIp,   setTargetIp]   = useState("");
  const [portStart,  setPortStart]  = useState(1);
  const [portEnd,    setPortEnd]    = useState(1024);
  const [bannerGrab, setBannerGrab] = useState(true);
  const [udp,        setUdp]        = useState(false);
  const [status,     setStatus]     = useState<"idle" | "loading" | "error">("idle");
  const [errMsg,     setErrMsg]     = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setStatus("loading");
    setErrMsg("");
    try {
      const scan = await api.scans.trigger(assetId, {
        target_ip:   targetIp,
        port_start:  portStart,
        port_end:    portEnd,
        banner_grab: bannerGrab,
        udp,
      });
      router.push(`/scans/${scan.id}`);
    } catch (err) {
      setStatus("error");
      setErrMsg(err instanceof Error ? err.message : "Failed to trigger scan");
    }
  }

  return (
    <div className="max-w-lg space-y-6">
      <h1 className="text-2xl font-bold">Trigger Scan</h1>

      <form onSubmit={submit} className="space-y-5">
        <div>
          <label className="block text-sm text-gray-400 mb-1">Target IP</label>
          <input
            type="text"
            required
            placeholder="192.168.1.1"
            value={targetIp}
            onChange={(e) => setTargetIp(e.target.value)}
            className="w-full rounded-lg border border-gray-700 bg-gray-900 px-3 py-2 text-sm font-mono placeholder:text-gray-500 focus:outline-none focus:ring-1 focus:ring-red-500"
          />
        </div>

        <div className="grid grid-cols-2 gap-4">
          <div>
            <label className="block text-sm text-gray-400 mb-1">Port start</label>
            <input
              type="number"
              min={1}
              max={65535}
              value={portStart}
              onChange={(e) => setPortStart(Number(e.target.value))}
              className="w-full rounded-lg border border-gray-700 bg-gray-900 px-3 py-2 text-sm font-mono focus:outline-none focus:ring-1 focus:ring-red-500"
            />
          </div>
          <div>
            <label className="block text-sm text-gray-400 mb-1">Port end</label>
            <input
              type="number"
              min={1}
              max={65535}
              value={portEnd}
              onChange={(e) => setPortEnd(Number(e.target.value))}
              className="w-full rounded-lg border border-gray-700 bg-gray-900 px-3 py-2 text-sm font-mono focus:outline-none focus:ring-1 focus:ring-red-500"
            />
          </div>
        </div>

        <div className="flex gap-6">
          <label className="flex items-center gap-2 text-sm cursor-pointer">
            <input
              type="checkbox"
              checked={bannerGrab}
              onChange={(e) => setBannerGrab(e.target.checked)}
              className="accent-red-500"
            />
            Banner grabbing
          </label>
          <label className="flex items-center gap-2 text-sm cursor-pointer">
            <input
              type="checkbox"
              checked={udp}
              onChange={(e) => setUdp(e.target.checked)}
              className="accent-red-500"
            />
            UDP scan
          </label>
        </div>

        {status === "error" && <p className="text-red-400 text-sm">{errMsg}</p>}

        <div className="flex gap-3">
          <button
            type="submit"
            disabled={status === "loading"}
            className="rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-50 px-5 py-2 text-sm font-semibold transition-colors"
          >
            {status === "loading" ? "Launching…" : "Launch Scan"}
          </button>
          <button
            type="button"
            onClick={() => router.back()}
            className="rounded-lg border border-gray-700 hover:border-gray-500 px-5 py-2 text-sm font-semibold transition-colors"
          >
            Cancel
          </button>
        </div>
      </form>
    </div>
  );
}
