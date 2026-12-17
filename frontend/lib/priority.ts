import type { Vulnerability } from "@/lib/api";

export interface VulnRow extends Vulnerability {
  port: number;
  service: string;
}

export type PriorityTone = "critical" | "high" | "medium" | "low";

/** Higher priority first; deterministic tie-breakers for stable UI/tests. */
export function sortVulnerabilities<T extends { priority?: number; cvss_score: number; cve_id: string }>(
  vulns: T[],
): T[] {
  return [...vulns].sort(
    (a, b) =>
      (b.priority ?? 0) - (a.priority ?? 0) ||
      (b.cvss_score ?? 0) - (a.cvss_score ?? 0) ||
      a.cve_id.localeCompare(b.cve_id),
  );
}

export function priorityTone(score: number): PriorityTone {
  if (score >= 85) return "critical";
  if (score >= 70) return "high";
  if (score >= 45) return "medium";
  return "low";
}

export const PRIORITY_TONE_CLASS: Record<PriorityTone, string> = {
  critical: "border-rose-400/30 bg-rose-400/10 text-rose-300",
  high: "border-orange-400/30 bg-orange-400/10 text-orange-300",
  medium: "border-amber-400/30 bg-amber-400/10 text-amber-200",
  low: "border-sky-400/30 bg-sky-400/10 text-sky-300",
};

export function priorityLabel(score: number): string {
  const tone = priorityTone(score);
  return {
    critical: "Critical priority",
    high: "High priority",
    medium: "Medium priority",
    low: "Low priority",
  }[tone];
}

export function formatEpss(value: number | null | undefined): string {
  if (value === null || value === undefined) return "sin dato";
  return `${(value * 100).toFixed(1)}%`;
}

export function matchLabel(matchedBy: string): string {
  return matchedBy === "cpe" ? "CPE" : "palabra clave";
}

export function explainPriority(
  vuln: Pick<
    Vulnerability,
    "cvss_score" | "epss_score" | "is_kev" | "matched_by" | "confidence" | "priority_reason"
  >,
): string {
  if (vuln.priority_reason) return vuln.priority_reason;
  const epss =
    vuln.epss_score === null || vuln.epss_score === undefined
      ? "EPSS sin dato"
      : `EPSS ${formatEpss(vuln.epss_score)}`;
  const kev = vuln.is_kev ? "KEV CISA" : "no KEV";
  return `CVSS ${vuln.cvss_score.toFixed(1)} · ${epss} · ${kev} · match ${matchLabel(vuln.matched_by)} ${Math.round((vuln.confidence ?? 0) * 100)}%`;
}

export function priorityBreakdown(
  vuln: Pick<
    Vulnerability,
    "cvss_score" | "epss_score" | "is_kev" | "confidence" | "priority"
  >,
): string {
  const cvssPart = (vuln.cvss_score ?? 0) * 5;
  const epssPart = (vuln.epss_score ?? 0) * 20;
  const kevPart = vuln.is_kev ? 25 : 0;
  const confPart = (vuln.confidence ?? 0) * 5;
  return `${vuln.priority}/100 = CVSS ${vuln.cvss_score.toFixed(1)}×5 (${cvssPart.toFixed(1)}) + EPSS ${formatEpss(vuln.epss_score)}×20 (${epssPart.toFixed(1)}) + KEV ${kevPart} + match ${Math.round((vuln.confidence ?? 0) * 100)}%×5 (${confPart.toFixed(1)})`;
}

export function countBySeverity(vulns: Pick<Vulnerability, "severity">[]): Record<string, number> {
  const counts: Record<string, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    NONE: 0,
  };
  for (const v of vulns) {
    counts[v.severity] = (counts[v.severity] ?? 0) + 1;
  }
  return counts;
}

export function maxPriority(vulns: Pick<Vulnerability, "priority">[]): number {
  return vulns.reduce((max, v) => Math.max(max, v.priority ?? 0), 0);
}
