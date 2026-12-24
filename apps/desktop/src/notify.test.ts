import { describe, expect, it } from "vitest";
import type { ScanReport } from "../../../packages/shared-types/src/generated";
import scenarios from "../../../packages/rules-engine/tests/third_party/scenarios.json";
import { CATEGORIES, loadSettings, observe, retract, saveSettings, type Category, type Memory } from "./notify";

const ALL = ["defender", "firewall", "windows_update", "autostart"] as const;
const ON = { defender: true, firewall: true, windows_update: true, autostart: true };
const report = (o: Partial<ScanReport> = {}): ScanReport => ({
  schema_version: "2.0",
  report_id: "22222222-2222-4222-8222-222222222222",
  generated_at: "2026-12-20T10:05:00Z",
  score: 100,
  status: "ok",
  events: [],
  checked_components: [...ALL],
  incomplete_components: [],
  incomplete_reasons: [],
  findings: [],
  infection_assessment: "not_assessed",
  ...o,
});
const off = (rule: string) => ({ rule_id: rule, severity: "high" as const, points: 10 });
const added = (id: string) => ({
  schema_version: "2.0" as const,
  event_id: id,
  occurred_at: "2026-12-20T10:00:00Z",
  kind: "autostart_added" as const,
  component: "autostart" as const,
  severity: "info" as const,
  anonymized: true,
});
/** Прогнать отчёты подряд; вернуть, что и когда сработало. */
function run(reports: ScanReport[], enabled: Record<Category, boolean> = ON) {
  let mem: Memory | null = null;
  return reports.map((r) => {
    const o = observe(mem, r, enabled);
    mem = o.mem;
    return o.fire;
  });
}

describe("уведомления по смене состояния", () => {
  it("первый отчёт — точка отсчёта: уже выключенная защита не даёт уведомления", () => {
    expect(run([report({ findings: [off("DEF-001")] })])).toEqual([[]]);
  });

  it("в порядке → выключено: одно уведомление; тот же отчёт и повтор состояния подавляются", () => {
    const bad = report({ findings: [off("DEF-001")] });
    expect(run([report(), bad, bad, report({ findings: [off("DEF-001")] })])).toEqual([[], ["defender"], [], []]);
  });

  it("выключено → включено → выключено: снова уведомляем (новое событие)", () => {
    const bad = report({ findings: [off("FW-001")] });
    expect(run([report(), bad, report(), bad])).toEqual([[], ["firewall"], [], ["firewall"]]);
  });

  it("«выключено → не удалось проверить» не даёт ничего, и возврат «выключено» не повторяет уведомление", () => {
    const bad = report({ findings: [off("WU-001")] });
    const unknown = report({ checked_components: ["defender", "firewall", "autostart"], incomplete_components: ["windows_update"] });
    expect(run([report(), bad, unknown, bad])).toEqual([[], ["windows_update"], [], []]);
  });

  it("«в порядке → не удалось проверить → выключено» — уведомляем: о выключении ещё не говорили", () => {
    const unknown = report({ checked_components: ["firewall"], incomplete_components: ["defender"] });
    expect(run([report(), unknown, report({ findings: [off("DEF-001")] })])).toEqual([[], [], ["defender"]]);
  });

  it("находка без проверенного компонента не считается состоянием", () => {
    const r = report({ checked_components: [], findings: [off("DEF-001")] });
    expect(run([report(), r])).toEqual([[], []]);
  });

  it("новая запись автозагрузки: по новому event_id; тот же id не повторяется; первый отчёт — отсчёт", () => {
    const a = report({ events: [added("a")] });
    const b = report({ events: [added("a"), added("b")] });
    expect(run([a, a, b, b])).toEqual([[], [], ["autostart"], []]);
  });

  it("отключённая категория молчит, но состояние помнится: после включения старое не всплывает", () => {
    const bad = report({ findings: [off("DEF-001")] });
    const muted = { ...ON, defender: false };
    let mem: Memory | null = null;
    const step = (r: ScanReport, en: Record<Category, boolean>) => {
      const o = observe(mem, r, en);
      mem = o.mem;
      return o.fire;
    };
    expect(step(report(), muted)).toEqual([]);
    expect(step(bad, muted)).toEqual([]);
    expect(step(bad, ON)).toEqual([]);
  });

  it("отключённая автозагрузка молчит", () => {
    expect(run([report(), report({ events: [added("a")] })], { ...ON, autostart: false })).toEqual([[], []]);
  });
});

describe("настройки уведомлений", () => {
  const store = () => {
    const m = new Map<string, string>();
    return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v) };
  };

  it("по умолчанию всё включено; мусор в хранилище — тоже значения по умолчанию", () => {
    expect(loadSettings(store())).toEqual(ON);
    for (const raw of ["{", "null", "[]", '"x"', '{"defender":0}']) {
      expect(loadSettings({ getItem: () => raw })).toEqual(ON);
    }
  });

  it("отключение категории сохраняется и читается", () => {
    const s = store();
    saveSettings({ ...ON, firewall: false }, s);
    expect(loadSettings(s)).toEqual({ ...ON, firewall: false });
  });

  it("хранилища нет или оно падает — без исключений", () => {
    expect(loadSettings(undefined)).toEqual(ON);
    expect(() => saveSettings(ON, { setItem: () => { throw new Error("quota"); } })).not.toThrow();
    expect(CATEGORIES).toHaveLength(4);
  });
});

describe("отказ ядра (предел частоты) не считается «сказано»", () => {
  /** Как App: ядро решает, показать ли; при отказе окно откатывает запомненное. */
  function app(shownFor: (i: number) => boolean, reports: ScanReport[]) {
    let mem: Memory | null = null;
    let calls = 0;
    return reports.map((r) => {
      const o = observe(mem, r, ON);
      mem = o.mem;
      return o.fire.map((c) => {
        const shown = shownFor(calls++);
        if (!shown) mem = retract(mem!, c, r);
        return shown;
      });
    });
  }

  it("показ → включено → выключено в пределах окна (отказ) → после окна уведомление всё же приходит", () => {
    const bad = report({ findings: [off("DEF-001")] });
    // 1-й вызов ядро показывает, 2-й (в пределах 10 минут) отказывает, 3-й (после окна) показывает.
    const shown = [true, false, true];
    expect(app((i) => shown[i], [report(), bad, report(), bad, bad, bad])).toEqual([[], [true], [], [false], [true], []]);
  });

  it("автозагрузка: при отказе новые event_id не считаются увиденными", () => {
    const a = report({ events: [added("a")] });
    const shown = [false, true];
    expect(app((i) => shown[i], [report(), a, a, a])).toEqual([[], [false], [true], []]);
  });
});

describe("откат касается только своего отчёта (T-0108)", () => {
  it("автозагрузка: откат убирает только новые event_id, а не уже сказанные", () => {
    const a = report({ report_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", events: [added("a")] });
    const ab = report({ report_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", events: [added("a"), added("b")] });
    const m0 = observe(null, report(), ON).mem;
    const m1 = observe(m0, a, ON); // a новое → сказано
    const m2 = observe(m1.mem, ab, ON); // b новое → ядро отказало
    expect(m2.fire).toEqual(["autostart"]);
    expect(retract(m2.mem, "autostart", ab).seen).toEqual(["a"]);
  });

  it("отказ по отчёту A после показанного B не меняет состояние B", () => {
    const bad = report({ report_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", findings: [off("DEF-001")] });
    const m0 = observe(null, report(), ON).mem;
    const a = observe(m0, bad, ON); // A: выключено, отказ придёт позже
    const b = observe(a.mem, report(), ON); // B: включено (новое состояние)
    // Отказ по A приходит позже: текущее состояние «ok» ≠ «off» из A, значит откат ничего не стирает.
    expect(retract(b.mem, "defender", bad)).toBe(b.mem);
    // А если состояние всё ещё из A — откатываем.
    expect(retract(a.mem, "defender", bad).known.defender).toBeUndefined();
  });

  it("равные значения из разных отчётов: отказ A не трогает записи B, отказ A и B откатывает каждый своё", () => {
    const badA = report({ report_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", findings: [off("DEF-001")], events: [added("x")] });
    const badB = report({ report_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", findings: [off("DEF-001")], events: [added("x"), added("y")] });
    const m0 = observe(null, report(), ON).mem;
    const a = observe(m0, badA, ON); // A: off и x записаны отчётом A
    const ok = observe(a.mem, report(), ON); // защита снова в порядке
    const b = observe(ok.mem, badB, ON); // B: тот же off, но записан отчётом B; y — новый
    expect(retract(b.mem, "defender", badA)).toBe(b.mem); // off принадлежит B
    expect(retract(b.mem, "defender", badB).known.defender).toBeUndefined();
    expect(retract(b.mem, "autostart", badA).seen).toEqual(["y"]); // откат A: только x
    expect(retract(b.mem, "autostart", badB).seen).toEqual(["x"]); // откат B: только y
  });

  it("выключено (DEF-001, уведомили) → частично подтверждён (DEF-007) → снова DEF-001: повторное уведомление", () => {
    const bad = report({ findings: [off("DEF-001")] });
    const partial = report({ findings: [off("DEF-007")] });
    expect(run([report(), bad, partial, bad])).toEqual([[], ["defender"], [], ["defender"]]);
  });
});

describe("защиту перехватил частично подтверждённый антивирус (T-0110)", () => {
  const partial = report({ findings: [off("DEF-007")] });
  const confirmed = report({ findings: [off("DEF-006")] });

  it("в порядке → частично подтверждён: ровно одно уведомление, повтор того же состояния — нет", () => {
    expect(run([report(), partial, partial, report({ findings: [off("DEF-007")] })])).toEqual([[], ["third_party_av"], [], []]);
  });

  it("полностью подтверждённый сторонний продукт — без уведомления", () => {
    expect(run([report(), confirmed, confirmed])).toEqual([[], [], []]);
  });

  it("первый отчёт — точка отсчёта; из «выключено» (уже сказали) — без второго уведомления", () => {
    expect(run([partial, partial])).toEqual([[], []]);
    expect(run([report(), report({ findings: [off("DEF-001")] }), partial])).toEqual([[], ["defender"], []]);
  });

  it("«не удалось проверить» не сбрасывает состояние; отключённая категория defender молчит", () => {
    const unknown = report({ checked_components: ["firewall"], incomplete_components: ["defender"] });
    expect(run([report(), partial, unknown, partial])).toEqual([[], ["third_party_av"], [], []]);
    expect(run([report(), partial], { ...ON, defender: false })).toEqual([[], []]);
  });

  it("отказ ядра: уведомление повторяется на следующем отчёте", () => {
    const m0 = observe(null, report(), ON).mem;
    const refused = retract(observe(m0, partial, ON).mem, "third_party_av", partial);
    expect(observe(refused, partial, ON).fire).toEqual(["third_party_av"]);
  });
});

describe("сторонний антивирус и брандмауэр: ложных уведомлений нет (T-0107)", () => {
  // Сценарии общие с Rust-тестом правил (packages/rules-engine/tests/third_party.rs): событие агента → находки.
  // Здесь — следующий шаг: находки → решение уведомлять. Было «в порядке», стало состояние сценария.
  for (const s of scenarios) {
    it(`${s.name}: ${s.note}`, () => {
      const now = report({ findings: s.rules.map((id) => ({ rule_id: id, severity: s.severity as "high", points: 0 })) });
      const fire = run([report(), now])[1];
      expect(fire).toEqual(typeof s.notify === "string" ? [s.notify] : s.notify ? [s.component] : []);
    });
  }

  it("активный сторонний продукт не даёт уведомления и при повторных отчётах", () => {
    for (const s of scenarios.filter((x) => !x.notify)) {
      const r = report({ findings: s.rules.map((id) => ({ rule_id: id, severity: s.severity as "info", points: 0 })) });
      expect(run([report(), r, r, report(), r])).toEqual([[], [], [], [], []]);
    }
  });
});
