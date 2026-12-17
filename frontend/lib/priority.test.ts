import { describe, expect, it } from "vitest";
import {
  countBySeverity,
  explainPriority,
  formatEpss,
  matchLabel,
  maxPriority,
  priorityBreakdown,
  priorityLabel,
  priorityTone,
  sortVulnerabilities,
} from "./priority";
import type { Vulnerability } from "./api";

function vuln(overrides: Partial<Vulnerability> = {}): Vulnerability {
  return {
    id: 1,
    cve_id: "CVE-2026-0001",
    description: "test",
    severity: "HIGH",
    cvss_score: 8.1,
    published_date: "2026-01-01",
    matched_by: "cpe",
    confidence: 0.95,
    priority: 80,
    ...overrides,
  };
}

describe("priority helpers", () => {
  it("sorts by priority, then CVSS, then CVE id", () => {
    const items = [
      vuln({ id: 1, cve_id: "CVE-B", priority: 70, cvss_score: 9.0 }),
      vuln({ id: 2, cve_id: "CVE-A", priority: 90, cvss_score: 7.0 }),
      vuln({ id: 3, cve_id: "CVE-C", priority: 70, cvss_score: 9.0 }),
      vuln({ id: 4, cve_id: "CVE-D", priority: 70, cvss_score: 9.0 }),
    ];
    const sorted = sortVulnerabilities(items).map((v) => v.cve_id);
    expect(sorted).toEqual(["CVE-A", "CVE-B", "CVE-C", "CVE-D"]);
  });

  it("maps priority scores to tones and labels", () => {
    expect(priorityTone(90)).toBe("critical");
    expect(priorityTone(75)).toBe("high");
    expect(priorityTone(50)).toBe("medium");
    expect(priorityTone(10)).toBe("low");
    expect(priorityLabel(90)).toBe("Critical priority");
    expect(priorityLabel(10)).toBe("Low priority");
  });

  it("formats EPSS and match labels", () => {
    expect(formatEpss(0.912)).toBe("91.2%");
    expect(formatEpss(null)).toBe("sin dato");
    expect(formatEpss(undefined)).toBe("sin dato");
    expect(matchLabel("cpe")).toBe("CPE");
    expect(matchLabel("keyword")).toBe("palabra clave");
  });

  it("explains priority using API reason or local fallback", () => {
    const withReason = explainPriority(
      vuln({ priority_reason: "CVSS 9.8 · KEV CISA" }),
    );
    expect(withReason).toBe("CVSS 9.8 · KEV CISA");

    const fallback = explainPriority(
      vuln({
        cvss_score: 9.8,
        epss_score: 0.5,
        is_kev: true,
        matched_by: "keyword",
        confidence: 0.55,
        priority_reason: "",
      }),
    );
    expect(fallback).toContain("CVSS 9.8");
    expect(fallback).toContain("EPSS 50.0%");
    expect(fallback).toContain("KEV CISA");
    expect(fallback).toContain("palabra clave 55%");
  });

  it("breaks priority into visible score contributions", () => {
    const text = priorityBreakdown(
      vuln({
        priority: 97,
        cvss_score: 9.8,
        epss_score: 0.9,
        is_kev: true,
        confidence: 0.95,
      }),
    );
    expect(text).toContain("97/100");
    expect(text).toContain("CVSS 9.8×5 (49.0)");
    expect(text).toContain("EPSS 90.0%×20 (18.0)");
    expect(text).toContain("KEV 25");
    expect(text).toContain("match 95%×5 (4.8)");
  });

  it("counts severities and max priority", () => {
    const items = [
      vuln({ id: 1, severity: "CRITICAL", priority: 97 }),
      vuln({ id: 2, severity: "HIGH", priority: 60 }),
      vuln({ id: 3, severity: "CRITICAL", priority: 85 }),
    ];
    const counts = countBySeverity(items);
    expect(counts.CRITICAL).toBe(2);
    expect(counts.HIGH).toBe(1);
    expect(counts.LOW).toBe(0);
    expect(maxPriority(items)).toBe(97);
    expect(maxPriority([])).toBe(0);
  });
});
