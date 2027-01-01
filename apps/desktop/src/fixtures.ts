// Тестовые отчёты для тестов и стенда preview.html. Данные выдуманные; в сборку приложения не попадают.
import type { History, ScanReport } from "../../../packages/shared-types/src/generated";

export const ALL_COMPONENTS = ["defender", "firewall", "windows_update", "autostart", "program", "process"] as const;

export const report = (o: Partial<ScanReport> = {}): ScanReport => ({
  schema_version: "2.0",
  report_id: "22222222-2222-4222-8222-222222222222",
  generated_at: "2026-12-20T10:05:00Z",
  score: 100,
  status: "ok",
  events: [],
  checked_components: [...ALL_COMPONENTS],
  incomplete_components: [],
  incomplete_reasons: [],
  findings: [],
  infection_assessment: "not_assessed",
  ...o,
});

/** `n` совпадений с уязвимостями: первое уже используется в атаках. */
export const vulnerabilitiesOf = (n: number, omitted = 0): NonNullable<ScanReport["vulnerabilities"]> => ({
  sources: [
    { source: "cisa_kev", state: "fresh", as_of: "2026-12-20T00:00:00Z" },
    { source: "nvd", state: "partial", as_of: "2026-12-20T00:00:00Z" },
  ],
  items: Array.from({ length: n }, (_, i) => ({
    cve: `CVE-2026-${String(i + 1).padStart(4, "0")}`,
    program: "Example Editor",
    version: "1.0",
    source: "nvd" as const,
    as_of: "2026-12-20T00:00:00Z",
    confidence: "medium" as const,
    known_exploited: i === 0,
  })),
  omitted,
});

export const historyOf = (): History => ({
  items: [
    {
      finding: { rule_id: "FW-001", severity: "high", component: "firewall", points: 20 },
      first_seen: "2026-12-18T09:00:00Z",
      last_seen: "2026-12-20T10:05:00Z",
    },
    {
      finding: { rule_id: "DEF-001", severity: "high", component: "defender", points: 30 },
      first_seen: "2026-12-10T12:00:00Z",
      last_seen: "2026-12-11T08:30:00Z",
      gone_at: "2026-12-11T09:30:00Z",
    },
    {
      finding: { rule_id: "WU-001", severity: "medium", component: "windows_update", points: 5 },
      first_seen: "2026-12-02T07:15:00Z",
      last_seen: "2026-12-20T10:05:00Z",
    },
  ],
  unread: ["2026-12-01T06:00:00Z"],
  truncated: false,
});
