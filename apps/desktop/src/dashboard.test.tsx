import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { report } from "./fixtures";
import { Dashboard, IDLE } from "./pages";
import { buildView, countSeverity, safeText } from "./report";
import { parseReply, type ReportLoad } from "./service";

const svc = { text: "работает", alarm: false };
const html = (load: ReportLoad) => renderToStaticMarkup(<Dashboard service={svc} load={load} />);

const finding = (i: number, o = {}) => ({ rule_id: "DEF-003", severity: "medium" as const, points: i, ...o });

describe("состояния загрузки и ошибки", () => {
  it("загрузка", () => {
    expect(html({ kind: "loading" })).toContain("Загрузка отчёта");
    expect(html({ kind: "loading" })).toContain('aria-busy="true"');
  });

  it("«отчёта нет» — не «в порядке»", () => {
    const h = html({ kind: "none" });
    expect(h).toContain("Проверка ещё не выполнялась");
    expect(h).not.toMatch(/из 100|проблем не найдено|Оценка:|Оценка \d/);
  });

  it("служба недоступна и ошибка — состояние неизвестно, без технических подробностей", () => {
    for (const k of ["unavailable", "error", "foreign"] as const) {
      const h = html({ kind: k });
      expect(h).toContain("неизвестно");
      expect(h).not.toMatch(/из 100|проблем не найдено/);
    }
  });

  it("ответ ядра: незнакомое или не по форме — не разобрано, ввод не цитируется", () => {
    expect(parseReply({ state: "no_report" })).toEqual({ state: "no_report" });
    expect(parseReply({ state: "foreign" })).toEqual({ state: "foreign" });
    for (const c of ["ok", "", null, undefined, 1, "SECRET", { state: "all_good" }, { state: "report", progress: 101 }])
      expect(parseReply(c)).toBeNull();
  });

  it("кнопка повторной проверки есть и блокируется на время проверки", () => {
    expect(html({ kind: "none" })).toContain("Проверить компьютер");
    expect(html({ kind: "report", report: report() })).toContain("Проверить ещё раз");
    const busy = renderToStaticMarkup(
      <Dashboard service={svc} load={{ kind: "none" }} scan={{ ...IDLE, running: true, progress: 10 }} />,
    );
    expect(busy).toMatch(/<button[^>]*disabled/);
  });

  it("тревога Link::Foreign сохраняется (role=alert — в строке состояния, см. shell.test)", () => {
    const h = renderToStaticMarkup(
      <Dashboard service={{ text: "тревога: x", alarm: true }} load={{ kind: "none" }} />,
    );
    expect(h).toContain('<p class="alarm">Служба: тревога: x</p>');
  });
});

describe("отчёт", () => {
  it("«не проверено» и «неполно» не показываются как «проверено»", () => {
    const r = report({ checked_components: ["defender"], incomplete_components: ["firewall"] });
    const states = Object.fromEntries(buildView(r).components.map((c) => [c.id, c.text]));
    expect(states.defender).toBe("проверено");
    expect(states.firewall).toBe("проверено не полностью");
    expect(states.windows_update).toBe("не проверено");
    expect(states.autostart).toBe("не проверено");
    const h = html({ kind: "report", report: r });
    expect(h).toContain("не проверено");
    expect(h).toContain("только по проверенному");
  });

  it("SmartScreen без личных настроек — «проверено не полностью» с пояснением, а не «включён» (T-0197)", () => {
    const r = report({
      status: "attention",
      score: 97,
      incomplete_components: ["smartscreen"],
      incomplete_reasons: [{ component: "smartscreen", reason: "user_profile_unread" }],
      findings: [{ rule_id: "CHK-101", severity: "low", points: 3, component: "smartscreen" }],
    });
    const v = buildView(r);
    const c = v.components.find((x) => x.id === "smartscreen")!;
    expect(c.text).toBe("проверено не полностью");
    expect(c.note).toContain("личные настройки SmartScreen");
    expect(c.note).toContain("через управление устройством (MDM), Guardian не проверяет");
    expect(v.problems[0].title).toBe("Проверено не полностью: SmartScreen");
    expect(v.problems[0].todo).toContain("личные настройки SmartScreen пока не проверяются");
    expect(v.problems[0].todo).not.toContain("Автозагрузка");
    const h = html({ kind: "report", report: r });
    expect(h).toContain("SmartScreen");
    expect(h).not.toMatch(/SmartScreen[^.]{0,40}включён/);
    // Нет отметок вовсе (сбой чтения) — «не проверено».
    expect(buildView(report()).components.find((x) => x.id === "smartscreen")!.text).toBe("не проверено");
  });

  it("SmartScreen выключен: находка с советом, без кнопки исправления (T-0197)", () => {
    for (const [rule_id, subject_label] of [
      ["SS-001", "smartscreen_off_policy"],
      ["SS-002", "smartscreen_off_machine"],
      ["SS-003", "smartscreen_edge_off_policy"],
    ] as const) {
      const p = buildView(report({ findings: [{ rule_id, severity: "high", points: 25, component: "smartscreen", subject_label }] })).problems[0];
      expect(p.title).toContain("SmartScreen");
      expect(p.label).toContain("выключен");
      expect(p.todo).not.toMatch(/http|скача/i);
      expect(p.fix).toBeUndefined();
    }
  });

  it("программы и процессы в incomplete — «список получен не полностью», как в CLI", () => {
    const v = buildView(report({ checked_components: ["defender"], incomplete_components: ["program", "process", "firewall"] }));
    const t = Object.fromEntries(v.components.map((c) => [c.id, c.text]));
    expect(t.program).toBe("список получен не полностью");
    expect(t.process).toBe("список получен не полностью");
    expect(t.firewall).toBe("проверено не полностью");
  });

  it("тексты меток брандмауэра точные", () => {
    const f = (l: "fw_profile_inactive" | "fw_public_inactive") =>
      buildView(report({ findings: [{ rule_id: "FW-004", severity: "low", points: 1, subject_label: l }] })).problems[0].label;
    expect(f("fw_profile_inactive")).toBe("ослаблен неиспользуемый профиль брандмауэра");
    expect(f("fw_public_inactive")).toBe("ослаблен публичный профиль брандмауэра (сейчас не используется)");
  });

  it("сторонняя защита без подтверждения PPL — с оговоркой, не «работает»", () => {
    const f = (l: "third_party_av_unverified" | "third_party_firewall_unverified") =>
      buildView(report({ findings: [{ rule_id: "DEF-007", severity: "low", points: 1, subject_label: l }] })).problems[0].label;
    expect(f("third_party_av_unverified")).toContain("подтверждён частично");
    expect(f("third_party_firewall_unverified")).toContain("подтверждён частично");
  });

  it("программы и процессы — «список получен, анализ пока не выполняется», как в CLI", () => {
    const v = buildView(report());
    for (const id of ["program", "process"]) {
      expect(v.components.find((c) => c.id === id)!.text).toBe("список получен, анализ пока не выполняется");
    }
    expect(v.components.find((c) => c.id === "defender")!.text).toBe("проверено");
    expect(html({ kind: "report", report: report() })).toContain("только по проверенному");
  });

  it("признаки заражения: итог не лучше «требует внимания», при любой оценке", () => {
    const v = buildView(report({ infection_assessment: "indicators_found", score: 100, status: "ok" }));
    expect(v.verdict).toBe("attention");
    expect(v.verdictText).not.toMatch(/не найдено/);
    expect(buildView(report({ infection_assessment: "indicators_found", status: "risk" })).verdict).toBe("risk");
    const h = html({ kind: "report", report: report({ infection_assessment: "indicators_found" }) });
    expect(h).toContain('role="alert"');
    expect(h).toContain("признаки заражения");
  });

  it("заражение не оценивалось — это не «чисто»", () => {
    expect(html({ kind: "report", report: report() })).toContain("это не «чисто»");
  });

  it("топ — не больше 5, по важности; есть «почему» и рекомендация из ru.json", () => {
    const findings = [
      finding(1),
      finding(2),
      finding(3),
      finding(4),
      finding(5),
      finding(6, { rule_id: "DEF-001", severity: "high" }),
      finding(7),
    ];
    const v = buildView(report({ findings, status: "attention", score: 40 }));
    expect(v.problems).toHaveLength(5);
    expect(v.more).toBe(2);
    expect(v.problems[0].ruleId).toBe("DEF-001");
    const h = html({ kind: "report", report: report({ findings }) });
    expect(h).toContain("Почему:");
    expect(h).toContain("Что сделать вручную:");
    expect(h).toContain("Защита от вредоносных программ в реальном времени не работает");
    expect((h.match(/<li><h3>/g) ?? []).length).toBe(5);
  });

  it("CHK-100 — «не проверено», с названием компонента; неизвестное правило — запасной текст", () => {
    const v = buildView(
      report({
        findings: [
          { rule_id: "CHK-100", severity: "medium", points: 5, component: "firewall" },
          { rule_id: "ZZZ-999", severity: "low", points: 1 },
        ],
      }),
    );
    expect(v.problems[0].title).toBe("Не проверено: Брандмауэр");
    expect(v.problems[0].why).toContain("не значит, что всё в порядке");
    expect(v.problems[1].why).toContain("Подробности недоступны");
  });

  it("метка subject_label — наша; имя объекта обезличено, очищено, ограничено и не вставляется как HTML", () => {
    const evil = `<img src=x onerror=alert(1)>\u202e${"A".repeat(200)}\u0000`;
    const r = report({
      events: [
        {
          schema_version: "2.0",
          event_id: "00000000-0000-4000-8000-000000000001",
          occurred_at: "2026-12-20T10:00:00Z",
          kind: "program_installed",
          component: "program",
          severity: "low",
          subject: { name: evil },
          anonymized: true,
        },
      ],
      findings: [
        { rule_id: "PRG-002", severity: "info", points: 0, event_id: "00000000-0000-4000-8000-000000000001" },
        { rule_id: "DEF-001", severity: "high", points: 1, subject_label: "defender_passive" },
      ],
    });
    const v = buildView(r);
    const obj = v.problems.find((p) => p.ruleId === "PRG-002")!.object!;
    expect(obj.length).toBeLessThanOrEqual(61);
    expect(obj).not.toContain("\u202e");
    expect(obj).not.toContain("\u0000");
    expect(v.problems.find((p) => p.ruleId === "DEF-001")!.label).toBe("Defender в пассивном режиме");
    const h = html({ kind: "report", report: r });
    expect(h).not.toContain("<img");
    expect(h).toContain("&lt;img");
  });

  it("новая программа не вытесняет из «Следующего шага» более важную находку", () => {
    const programs = Array.from({ length: 10 }, () => ({ rule_id: "PRG-002", severity: "info" as const, points: 0 }));
    for (const severity of ["low", "medium"] as const) {
      const v = buildView(report({ findings: [...programs, finding(3, { severity })] }));
      expect(v.problems[0].ruleId).toBe("DEF-003");
      expect(v.next.from).toBe(v.problems[0].title);
    }
    const alone = buildView(report({ findings: programs.slice(0, 1) }));
    expect(alone.verdict).toBe("ok");
    expect(alone.problems[0].title).toContain("программа");
  });

  it("отчёт из истории с удалённым правилом PRG-001 открывается", () => {
    const r = report({ findings: [{ rule_id: "PRG-001", severity: "low", points: 3 }] });
    expect(buildView(r).problems[0].ruleId).toBe("PRG-001");
    expect(html({ kind: "report", report: r })).toContain("из 100");
  });

  it("safeText: не строка → пусто; управляющие заменяются; лимит", () => {
    expect(safeText(42)).toBe("");
    expect(safeText("a\nb")).toBe("a?b");
    expect(safeText("x".repeat(70))).toHaveLength(61);
  });

  it("проблем нет, но проверено не всё — нет утверждения «всё в порядке»", () => {
    const h = html({ kind: "report", report: report({ checked_components: [] }) });
    expect(h).not.toMatch(/всё в порядке|защищён/);
    expect(h).toContain("не проверено");
  });
});

describe("карточки проблем (T-0131)", () => {
  it("важность каждой карточки передана текстом, не только цветом и значком", () => {
    const words = { critical: "критическая", high: "высокая", medium: "средняя", low: "низкая", info: "к сведению" } as const;
    const levels = Object.keys(words) as (keyof typeof words)[];
    const h = html({ kind: "report", report: report({ findings: levels.map((severity) => finding(1, { severity })) }) });
    const cards = h.match(/<li><h3>.*?<\/li>/g) ?? [];
    expect(cards).toHaveLength(levels.length);
    cards.forEach((c, i) => {
      expect(c).toMatch(/<h3><span class="row-icon tone-\w+"><svg/);
      expect(c.replace(/<[^>]*>/g, "")).toContain(`Важность: ${words[levels[i]]} (DEF-003)`);
    });
  });

  it("«Следующий шаг» — перед списком проблем", () => {
    const h = html({ kind: "report", report: report({ findings: [finding(1)] }) });
    expect(h.indexOf("Следующий шаг</h2>")).toBeGreaterThan(-1);
    expect(h.indexOf("Следующий шаг</h2>")).toBeLessThan(h.indexOf("Главные проблемы</h2>"));
  });
});

describe("карточка «Оценка защиты» (T-0130)", () => {
  const ring = (h: string) => h.match(/<div[^>]*role="img"[^>]*>.*?<\/div><\/div>/)?.[0] ?? "";
  const label = (h: string) => ring(h).match(/aria-label="([^"]*)"/)?.[1];

  it("aria-label кольца — число и вердикт словом", () => {
    const h = html({ kind: "report", report: report({ score: 72, status: "attention" }) });
    expect(label(h)).toMatch(/^Оценка 72 из 100, требует внимания/);
    expect(label(html({ kind: "report", report: report({ score: 45, status: "risk" }) }))).toMatch(/45 из 100, под риском/);
    expect(label(html({ kind: "report", report: report() }))).toMatch(/100 из 100, проблем не найдено/);
  });

  it("неполная проверка — пометка «только по проверенному» и в aria-label", () => {
    const h = html({ kind: "report", report: report({ checked_components: ["defender"] }) });
    expect(label(h)).toContain("только по проверенному");
  });

  it("без отчёта и без службы — «нет данных», кольцо без числа", () => {
    for (const k of ["none", "unavailable", "error", "foreign"] as const) {
      const h = html({ kind: k });
      expect(ring(h).replace(/<[^>]*>/g, "")).toBe("нет данных");
      expect(label(h)).toBe("Оценка защиты: нет данных");
    }
  });

  it("загрузка (T-0136) — скелет вместо карточек, без чисел: ни 0, ни 100", () => {
    const h = html({ kind: "loading" });
    expect(h).toContain('class="skeleton"');
    expect(h).not.toMatch(/role="img"|из 100|всего|Все проблемы/);
  });

  it("у каждого компонента — текст состояния и значок, не только цвет", () => {
    const r = report({ checked_components: ["defender", "program"], incomplete_components: ["firewall", "process"] });
    const h = html({ kind: "report", report: r });
    const esc = (t: string) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    for (const c of buildView(r).components) {
      const row = `<li><span class="row-icon tone-\\w+"><svg[^]*?</span><span class="row-text">${esc(c.name)}: `;
      expect(h).toMatch(new RegExp(`${row}<span class="state state-${c.state}">${esc(c.text)}</span>`));
    }
    expect(h).toContain("служба не видит, какая программа");
    expect(h).toMatch(/HKCU[^<]*не проверено/);
  });
});

describe("карточка «Проблемы по важности» (T-0132)", () => {
  const card = (h: string) => h.match(/<section[^>]*aria-labelledby="sev-h"[^>]*>.*?<\/section>/)?.[0] ?? "";
  const label = (h: string) => card(h).match(/role="img" aria-label="([^"]*)"/)?.[1] ?? card(h).match(/aria-label="([^"]*)" role="img"/)?.[1];
  const sev = (severity: "critical" | "high" | "medium" | "low" | "info", n = 1) =>
    Array.from({ length: n }, (_, i) => finding(i, { severity }));

  it("подсчёт по всем находкам, а не по топ-5; пустой список — нули", () => {
    const f = [...sev("critical", 2), ...sev("high", 6), ...sev("medium", 9), ...sev("low", 7)];
    expect(countSeverity(f)).toEqual({ critical: 2, high: 6, medium: 9, low: 7, info: 0 });
    expect(countSeverity([])).toEqual({ critical: 0, high: 0, medium: 0, low: 0, info: 0 });
  });

  it("кольцо: всего в центре, aria-label — числа по всем уровням, в легенде и нули", () => {
    const h = html({ kind: "report", report: report({ findings: [...sev("critical", 2), ...sev("medium", 9), ...sev("info")] }) });
    expect(label(h)).toBe("Проблемы по важности: всего 12; критическая — 2, высокая — 0, средняя — 9, низкая — 0, к сведению — 1");
    expect(card(h)).toContain('<strong class="score">12</strong>');
    expect(card(h)).toMatch(/Высокая<\/span><strong>0<\/strong>/);
    expect(card(h)).toContain("Все проблемы");
    expect(card(h)).not.toContain("показано не всё");
  });

  it("урезанный отчёт — пометка «показано не всё»", () => {
    const h = html({ kind: "report", report: report({ findings: sev("high", 3), truncated: true }) });
    expect(card(h)).toContain("показано не всё");
    expect(label(h)).toContain("показано не всё");
  });

  it("находок нет — текст вместо кольца; отчёта нет — «нет данных»", () => {
    const empty = card(html({ kind: "report", report: report() }));
    expect(empty).toContain("В проверенном проблем не найдено");
    expect(empty).not.toContain('role="img"');
    for (const k of ["none", "unavailable", "error", "foreign"] as const) {
      const c = card(html({ kind: k }));
      expect(c).toContain("нет данных");
      expect(c).not.toMatch(/role="img"|Все проблемы/);
    }
  });
});
