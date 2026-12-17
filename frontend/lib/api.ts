const BASE = "/api/v1";

let refreshInflight: Promise<boolean> | null = null;

async function refreshAccessToken(): Promise<boolean> {
  if (typeof window === "undefined") return false;
  if (refreshInflight) return refreshInflight;

  refreshInflight = (async () => {
    try {
      const res = await fetch(`${BASE}/auth/refresh`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
        credentials: "same-origin",
      });
      return res.ok;
    } catch {
      return false;
    } finally {
      refreshInflight = null;
    }
  })();

  return refreshInflight;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const doFetch = () =>
    fetch(`${BASE}${path}`, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...(init?.headers ?? {}),
      },
      credentials: "same-origin",
    });

  let res = await doFetch();

  if (res.status === 401 && typeof window !== "undefined" && !path.startsWith("/auth/")) {
    const refreshed = await refreshAccessToken();
    if (refreshed) {
      res = await doFetch();
    } else {
      window.location.href = "/login";
    }
  }

  if (!res.ok) {
    const raw = await res.text();
    let detail = raw;
    try {
      const parsed = JSON.parse(raw) as { detail?: string };
      if (parsed.detail) detail = parsed.detail;
    } catch {
      // keep raw response
    }
    throw new Error(detail || `API error ${res.status}`);
  }
  if (res.status === 204) return undefined as T;
  const envelope = (await res.json()) as { data: T };
  return envelope.data;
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
  const envelope = (await res.json()) as { data: T };
  return envelope.data;
}

export interface TokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
}

export interface Asset {
  id: number;
  subnet: string;
  label: string;
  created_at: string;
  last_scanned_at: string | null;
  latest_scan_status: "pending" | "running" | "done" | "failed" | null;
  vulnerability_count: number;
  tags?: string[];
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
  epss_score?: number | null;
  is_kev?: boolean;
  matched_by: "cpe" | "keyword" | string;
  confidence: number;
  priority: number;
  priority_reason?: string;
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

async function loginRequest(
  username: string,
  password: string,
  totpCode?: string,
  backupCode?: string,
): Promise<TokenResponse> {
  const res = await fetch(`${BASE}/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    body: JSON.stringify({
      username,
      password,
      totp_code: totpCode ?? null,
      backup_code: backupCode ?? null,
    }),
  });
  if (!res.ok) {
    const data = (await res.json().catch(() => null)) as { detail?: string } | null;
    throw new Error(data?.detail ?? `Login failed (${res.status})`);
  }
  const envelope = (await res.json()) as { data: TokenResponse };
  return envelope.data;
}

export interface ScanPage {
  items: Scan[];
  next_cursor: number | null;
}

export interface DiffVuln {
  cve_id: string;
  severity: string;
  cvss_score: number;
  port: number;
  service: string;
}

export interface ScanDiff {
  scan_id_a: number;
  scan_id_b: number;
  new_vulnerabilities: DiffVuln[];
  resolved_vulnerabilities: DiffVuln[];
  new_open_ports: number[];
  closed_ports: number[];
}

export interface DashboardStats {
  total_assets: number;
  total_scans: number;
  scans_by_status: { pending: number; running: number; done: number; failed: number };
  vulnerabilities_by_severity: { critical: number; high: number; medium: number; low: number };
  recent_scan_ids: number[];
}

export interface ApiKey {
  id: number;
  name: string;
  username: string;
  is_active: boolean;
  created_at: string;
  last_used_at: string | null;
}

export interface ApiKeyCreated extends ApiKey {
  key: string;
}

export interface DiscoverResult {
  created: Asset[];
  existing: Asset[];
  total_discovered: number;
}

export interface TotpSetup {
  secret: string;
  otpauth_uri: string;
  backup_codes: string[];
}

export const api = {
  auth: {
    login: loginRequest,
    logout: () => request<null>("/auth/logout", { method: "POST" }),
    totpSetup: (password: string) =>
      request<TotpSetup>("/auth/totp/setup", {
        method: "POST",
        body: JSON.stringify({ password }),
      }),
    totpVerify: (code: string) =>
      request<null>("/auth/totp/verify", { method: "POST", body: JSON.stringify({ code }) }),
    totpDisable: (code: string) =>
      request<null>("/auth/totp/disable", { method: "POST", body: JSON.stringify({ code }) }),
  },
  assets: {
    list: (params?: { q?: string; label?: string; tags?: string }) => {
      const qs = new URLSearchParams(params as Record<string, string>).toString();
      return request<Asset[]>(`/scans/assets${qs ? `?${qs}` : ""}`);
    },
    get: (assetId: number) => request<Asset>(`/scans/assets/${assetId}`),
    create: (body: { subnet: string; label?: string }) =>
      request<Asset>("/scans/assets", { method: "POST", body: JSON.stringify(body) }),
    delete: (assetId: number) =>
      request<void>(`/scans/assets/${assetId}`, { method: "DELETE" }),
    scans: (assetId: number) =>
      request<Scan[]>(`/scans/assets/${assetId}/scans`),
    discover: (network: string) =>
      request<DiscoverResult>(`/scans/assets/discover?network=${encodeURIComponent(network)}`, { method: "POST" }),
  },
  scans: {
    list: (limit = 50, cursor?: number, status?: string, targetIp?: string) => {
      const params = new URLSearchParams({ limit: String(limit) });
      if (cursor) params.set("cursor", String(cursor));
      if (status) params.set("status", status);
      if (targetIp) params.set("target_ip", targetIp);
      return request<Scan[]>(`/scans?${params}`);
    },
    trigger: (assetId: number, body: object) =>
      request<Scan>(`/scans/assets/${assetId}/scan`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    get: (scanId: number) => request<ScanDetail>(`/scans/${scanId}`),
    cancel: (scanId: number) =>
      request<void>(`/scans/${scanId}`, { method: "DELETE" }),
    diff: (idA: number, idB: number) =>
      request<ScanDiff>(`/scans/${idA}/diff/${idB}`),
  },
  dashboard: {
    risk: () => request<RiskSummary>("/scans/dashboard/risk"),
    stats: () => request<DashboardStats>("/scans/dashboard/stats"),
  },
  apiKeys: {
    list: () => request<ApiKey[]>("/api-keys"),
    create: (name: string, expiresAt?: string) =>
      request<ApiKeyCreated>("/api-keys", {
        method: "POST",
        body: JSON.stringify({ name, expires_at: expiresAt ?? null }),
      }),
    revoke: (keyId: number) =>
      request<void>(`/api-keys/${keyId}`, { method: "DELETE" }),
  },
};
