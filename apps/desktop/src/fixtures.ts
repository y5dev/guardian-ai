// Тестовые отчёты для тестов и стенда preview.html. Данные выдуманные; в сборку приложения не попадают.
import type { ScanReport } from "../../../packages/shared-types/src/generated";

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
