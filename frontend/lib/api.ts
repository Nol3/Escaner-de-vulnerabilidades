const BASE = "/api/v1";

function authHeader(): Record<string, string> {
  if (typeof window === "undefined") return {};
  const token = localStorage.getItem("vuln-scanner-token");
  return token ? { Authorization: `Bearer ${token}` } : {};
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...authHeader(), ...init?.headers },
    ...init,
  });
  if (!res.ok) throw new Error(`API error ${res.status}: ${await res.text()}`);
  return res.json() as Promise<T>;
}

export async function serverRequest<T>(path: string, token: string): Promise<T> {
  const backendUrl = process.env.BACKEND_URL ?? "http://backend:8000";
  const res = await fetch(`${backendUrl}/api/v1${path}`, {
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    cache: "no-store",
  });
  if (!res.ok) throw new Error(`API error ${res.status}: ${await res.text()}`);
  return res.json() as Promise<T>;
}

export interface Asset {
  id: number;
  subnet: string;
  label: string;
  created_at: string;
}

export interface Scan {
  id: number;
  asset_id: number;
  target_ip: string;
  status: "pending" | "running" | "done" | "failed";
  started_at: string | null;
  finished_at: string | null;
  duration_ms: number;
  celery_task_id: string;
}

export interface Vulnerability {
  id: number;
  cve_id: string;
  description: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE";
  cvss_score: number;
  published_date: string;
}

export interface PortResult {
  id: number;
  port: number;
  state: string;
  service: string;
  version: string;
  banner: string;
  vulnerabilities: Vulnerability[];
}

export interface ScanDetail extends Scan {
  ports: PortResult[];
}

export interface RiskSummary {
  total_assets: number;
  total_scans: number;
  open_ports: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export const api = {
  assets: {
    list: () => request<Asset[]>("/scans/assets"),
    create: (body: { subnet: string; label?: string }) =>
      request<Asset>("/scans/assets", { method: "POST", body: JSON.stringify(body) }),
  },
  scans: {
    list: (limit = 100, offset = 0) =>
      request<Scan[]>(`/scans?limit=${limit}&offset=${offset}`),
    trigger: (assetId: number, body: object) =>
      request<Scan>(`/scans/assets/${assetId}/scan`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    get: (scanId: number) => request<ScanDetail>(`/scans/${scanId}`),
  },
  dashboard: {
    risk: () => request<RiskSummary>("/scans/dashboard/risk"),
  },
};
