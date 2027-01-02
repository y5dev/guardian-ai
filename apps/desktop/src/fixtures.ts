// Тестовые отчёты для тестов и стенда preview.html. Данные выдуманные; в сборку приложения не попадают.
import type { AiReport, Component, History, ScanReport, SecurityEvent } from "../../../packages/shared-types/src/generated";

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

/** История с изменениями за последние дни относительно `now`: появилась, пропала, была с первой проверки, старая. */
export const recentHistoryOf = (now = Date.now()): History => {
  const ago = (days: number) => new Date(now - days * 86_400_000).toISOString();
  return {
    items: [
      { finding: { rule_id: "FW-001", severity: "high", component: "firewall", points: 20 }, first_seen: ago(2), last_seen: ago(0) },
      { finding: { rule_id: "WU-001", severity: "medium", component: "windows_update", points: 5 }, first_seen: ago(30), last_seen: ago(0) },
      { finding: { rule_id: "DEF-001", severity: "high", component: "defender", points: 30 }, first_seen: ago(30), last_seen: ago(4), gone_at: ago(3) },
      { finding: { rule_id: "DEF-003", severity: "medium", component: "defender", points: 5 }, first_seen: ago(20), last_seen: ago(10), gone_at: ago(9) },
    ],
    unread: [],
    truncated: false,
    earliest_report_at: ago(30),
  };
};

const aiEvent = (event_id: string, component: Component): SecurityEvent => ({
  schema_version: "2.0",
  event_id,
  occurred_at: "2026-12-20T10:05:00Z",
  kind: "protection_state_changed",
  component,
  severity: "high",
  anonymized: true,
});
const AI_DEF = "11111111-1111-4111-8111-000000000001";
const AI_FW = "11111111-1111-4111-8111-000000000002";

/** Локальный отчёт, на находки которого ссылается `AI_REPLY`. */
export const aiSample = (): ScanReport =>
  report({
    score: 50,
    status: "risk",
    events: [aiEvent(AI_DEF, "defender"), aiEvent(AI_FW, "firewall")],
    findings: [
      { rule_id: "DEF-001", severity: "high", component: "defender", event_id: AI_DEF, points: 30 },
      { rule_id: "FW-001", severity: "high", component: "firewall", event_id: AI_FW, points: 20 },
    ],
  });

export const AI_REPLY: AiReport = {
  schema_version: "2.0",
  summary: "Две части защиты Windows выключены: антивирус не следит за файлами, а брандмауэр не закрывает входящие подключения.",
  advice: [
    {
      schema_version: "2.0",
      event_id: AI_DEF,
      explanation: "Пока защита в реальном времени выключена, вредный файл может запуститься раньше, чем его проверят.",
      action_id: "enable_defender_realtime",
    },
    {
      schema_version: "2.0",
      event_id: AI_FW,
      explanation: "В общей сети, например в кафе, другие устройства смогут обращаться к вашему компьютеру.",
      action_id: "enable_firewall",
    },
  ],
};
