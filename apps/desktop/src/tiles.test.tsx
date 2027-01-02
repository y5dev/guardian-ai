// T-0138: плашки состояния Defender и службы в блоке итога.
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { DefenderSummary, ScanReport } from "../../../packages/shared-types/src/generated";
import { report } from "./fixtures";
import { Dashboard, IDLE, type Scan } from "./pages";
import { describeService, type ServiceView } from "./service";

const finding = (rule_id: string, severity: "info" | "low" | "medium" = "info") => ({ rule_id, severity, points: 0 });
const DEF_006 = finding("DEF-006");
const DEF_007 = finding("DEF-007", "low");

const html = (r: ScanReport, service: ServiceView = describeService("running"), scan: Scan = IDLE) =>
  renderToStaticMarkup(<Dashboard service={service} load={{ kind: "report", report: r }} scan={scan} />);
/** Только блок плашек (с примечанием) — остальной экран свои «в порядке» говорит сам. */
const tiles = (h: string) => /<div class="tiles">.*?<\/ul>.*?<\/div>/s.exec(h)?.[0] ?? "";
const tile = (h: string, id: "realtime" | "bases" | "service") =>
  new RegExp(`<li data-tile="${id}".*?</li>`, "s").exec(h)?.[0] ?? "";
const text = (h: string) => h.replace(/<svg.*?<\/svg>/gs, "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
const withSummary = (defender_summary: DefenderSummary, o: Partial<ScanReport> = {}) =>
  html(report({ defender_summary, ...o }));

describe("плашки Defender", () => {
  it.each([
    ["on", "вкл", "tone-ok"],
    ["off", "выкл", "tone-warn"],
    ["unknown", "неизвестно", "tone-unknown"],
  ] as const)("защита %s → «%s»", (realtime, value, tone) => {
    const t = tile(withSummary({ realtime }), "realtime");
    expect(text(t)).toBe(`Защита в реальном времени ${value}`);
    expect(t).toContain(tone);
  });

  it("возраст баз: дни, меньше суток, нет поля", () => {
    const bases = (signature_age_days?: number) =>
      tile(withSummary({ realtime: "on", signature_age_days }), "bases");
    expect(text(bases(3))).toBe("Базы Defender обновлены 3 дн. назад");
    expect(bases(3)).toContain("tone-ok");
    expect(text(bases(0))).toBe("Базы Defender обновлены меньше суток назад");
    expect(text(bases(undefined))).toBe("Базы Defender неизвестно");
    expect(bases(undefined)).not.toContain("tone-ok");
  });

  it("устаревшие базы (DEF-003) — предупреждение цветом и текстом", () => {
    const t = tile(
      withSummary({ realtime: "on", signature_age_days: 30 }, { findings: [finding("DEF-003", "medium")] }),
      "bases",
    );
    expect(text(t)).toBe("Базы Defender обновлены 30 дн. назад — устарели");
    expect(t).toContain("tone-warn");
  });

  it("урезанный отчёт: находка об устаревании могла выпасть — базы не зелёные", () => {
    const t = tile(withSummary({ realtime: "on", signature_age_days: 30 }, { truncated: true }), "bases");
    expect(t).not.toContain("tone-ok");
  });

  it("без сводки плашек Defender нет, а не «выкл»", () => {
    const t = tiles(html(report()));
    expect(t).not.toContain('data-tile="realtime"');
    expect(t).not.toContain('data-tile="bases"');
    expect(t).not.toContain("выкл");
    expect(t).toContain('data-tile="service"');
  });

  it("not_applicable с DEF-006 — «работает другой антивирус», без плашки баз", () => {
    const h = withSummary({ realtime: "not_applicable" }, { findings: [DEF_006] });
    expect(text(tile(h, "realtime"))).toBe("Защита в реальном времени работает другой антивирус");
    expect(tile(h, "realtime")).toContain("tone-ok");
    expect(tile(h, "bases")).toBe("");
  });

  it.each([
    ["с DEF-007", [DEF_007], "другой антивирус, подтверждён частично"],
    ["с DEF-006 и DEF-007", [DEF_006, DEF_007], "другой антивирус, подтверждён частично"],
    ["без DEF-006", [], "другой антивирус, не подтверждён"],
  ] as const)("not_applicable %s не выглядит как «в порядке»", (_, findings, value) => {
    const h = withSummary({ realtime: "not_applicable" }, { findings: [...findings] });
    const t = tile(h, "realtime");
    expect(text(t)).toBe(`Защита в реальном времени ${value}`);
    // ни цвет, ни значок, ни текст (в том числе в aria-label)
    expect(t).toContain("tone-unknown");
    expect(t).not.toMatch(/tone-ok|aria-label|в порядке|не применимо|работает другой/);
    expect(t).not.toContain(tile(withSummary({ realtime: "on" }), "realtime").match(/<path d="[^"]+"/)![0]);
  });

  it("с DEF-007 рядом видна сама находка, даже если она не в топе проблем", () => {
    const others = Array.from({ length: 6 }, () => finding("DEF-005", "medium"));
    const h = withSummary({ realtime: "not_applicable" }, { findings: [...others, DEF_007] });
    expect(tiles(h)).toContain("DEF-007: Defender не основной антивирус");
    expect(tiles(withSummary({ realtime: "not_applicable" }))).not.toContain("DEF-007");
  });

  it("прежний отчёт (идёт новая проверка) не зелёный", () => {
    const r = report({ defender_summary: { realtime: "on", signature_age_days: 1 } });
    const t = tiles(html(r, describeService("running"), { ...IDLE, running: true }));
    expect(tile(t, "realtime")).not.toContain("tone-ok");
    expect(tile(t, "bases")).not.toContain("tone-ok");
  });
});

describe("плашки при неполной проверке Defender (T-0222)", () => {
  const unchecked = { checked_components: ["firewall" as const], incomplete_components: ["defender" as const] };

  it.each([
    ["realtime", "Защита в реальном времени вкл"],
    ["bases", "Базы Defender обновлены 1 дн. назад"],
  ] as const)("%s: полная проверка — зелёная, неполная — unknown с подписью", (id, full) => {
    const summary = { realtime: "on", signature_age_days: 1 } as const;
    const ok = tile(withSummary(summary), id);
    expect(text(ok)).toBe(full);
    expect(ok).toContain("tone-ok");
    const t = tile(withSummary(summary, unchecked), id);
    // подпись — обычный текст: видна без цвета и читается диктором
    expect(text(t)).toBe(`${full}, проверено не полностью`);
    expect(t).toContain("tone-unknown");
    expect(t).not.toContain("tone-ok");
  });

  it("выключенная защита и устаревшие базы остаются предупреждением", () => {
    const h = withSummary(
      { realtime: "off", signature_age_days: 30 },
      { ...unchecked, findings: [finding("DEF-003", "medium")] },
    );
    expect(text(tile(h, "realtime"))).toBe("Защита в реальном времени выкл");
    expect(tile(h, "realtime")).toContain("tone-warn");
    expect(text(tile(h, "bases"))).toBe("Базы Defender обновлены 30 дн. назад — устарели");
    expect(tile(h, "bases")).toContain("tone-warn");
  });

  it("плашка службы не меняется", () => {
    const t = tile(withSummary({ realtime: "on" }, unchecked), "service");
    expect(text(t)).toBe("Служба Guardian работает");
    expect(t).toContain("tone-ok");
  });
});

describe("плашка службы", () => {
  it.each([
    [describeService("running"), "работает", "tone-ok"],
    [describeService("unavailable"), "недоступна", "tone-warn"],
    [describeService("foreign"), "недоступна", "tone-warn"],
    [{ text: "проверка…", alarm: false }, "проверка…", "tone-unknown"],
  ])("%o → «%s»", (service, value, tone) => {
    const t = tile(html(report(), service), "service");
    expect(text(t)).toBe(`Служба Guardian ${value}`);
    expect(t).toContain(tone);
  });
});
