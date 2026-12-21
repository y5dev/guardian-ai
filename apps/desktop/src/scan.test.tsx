import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ScanReport } from "../../../packages/shared-types/src/generated";
import { Dashboard } from "./pages";
import { buildView } from "./report";
import { INITIAL, MAX_LOST, SLOW_TICKS, parseReply, step, type Action, type Reply, type Screen } from "./service";

const svc = { text: "работает", alarm: false };
const report = (o: Partial<ScanReport> = {}): ScanReport => ({
  schema_version: "2.0",
  report_id: "22222222-2222-4222-8222-222222222222",
  generated_at: "2026-12-20T10:05:00Z",
  score: 100,
  status: "ok",
  events: [],
  checked_components: ["defender", "firewall", "windows_update", "autostart", "program", "process"],
  incomplete_components: [],
  findings: [],
  infection_assessment: "not_assessed",
  ...o,
});
const OLD = report();

const run = (s: Screen, state: Reply["state"], action: Action, extra: Partial<Reply> = {}) =>
  step(s, { state, ...extra }, action);
const idleWithOld: Screen = { ...INITIAL, load: { kind: "report", report: OLD }, lastEnd: "done" };
const view = (s: Screen) => renderToStaticMarkup(<Dashboard service={svc} load={s.load} scan={s} />);

describe("разбор ответа ядра", () => {
  it("принимает прогресс 0–100 и отчёт по форме; остальное — null", () => {
    expect(parseReply({ state: "scan_running", progress: 40 })).toEqual({ state: "scan_running", progress: 40 });
    expect(parseReply({ state: "report", report: OLD })?.report).toBe(OLD);
    expect(parseReply({ state: "report", report: { score: 1 } })).toBeNull();
    expect(parseReply({ state: "scan_running", progress: "40" })).toBeNull();
    expect(parseReply({ state: "scan_running", progress: -1 })).toBeNull();
  });
});

describe("переходы экрана", () => {
  it("первая проверка: нет отчёта → запуск → идёт → готово", () => {
    let s = run(INITIAL, "no_report", "poll");
    expect(s.load).toEqual({ kind: "none" });
    expect(view(s)).toContain("Первая проверка");
    expect(view(s)).toContain("Проверить компьютер");
    expect(view(s)).toMatch(/без учётной записи|не требует учётной записи/);
    s = run(s, "scan_started", "rescan", { progress: 0 });
    expect(s.running).toBe(true);
    s = run(s, "scan_running", "poll", { progress: 40 });
    expect(s.progress).toBe(40);
    const h = view(s);
    expect(h).toContain("Проверка идёт: 40%");
    expect(h).toContain("Отменить проверку");
    expect(h).toContain("другой пользователь");
    s = run(s, "report", "poll", { report: OLD });
    expect(s.running).toBe(false);
    expect(s.load).toEqual({ kind: "report", report: OLD });
  });

  it("отмена: «отменяем», пока этап дорабатывает; потом «отменена», прежний отчёт виден с датой", () => {
    let s = run(idleWithOld, "scan_started", "rescan", { progress: 0 });
    s = run(s, "scan_canceled", "cancel");
    expect(s.canceling).toBe(true);
    expect(s.running).toBe(true);
    let h = view(s);
    expect(h).toContain("Отменяем");
    expect(h).not.toContain("Отменить проверку");
    expect(h).not.toMatch(/Проверка отменена/);
    s = run(s, "scan_running", "poll", { progress: 60, report: OLD });
    expect(s.canceling).toBe(true);
    s = run(s, "scan_canceled", "poll", { report: OLD });
    expect(s.running).toBe(false);
    expect(s.notice).toBe("canceled");
    h = view(s);
    expect(h).toContain("Проверка отменена");
    expect(h).toContain("другой пользователь");
    expect(h).toContain("прежний отчёт от 2026-12-20T10:05:00Z");
  });

  it("проверка после отменённой не отменяется: кнопки нет, сказано честно", () => {
    let s = run(idleWithOld, "scan_canceled", "poll", { report: OLD });
    s = run(s, "scan_started", "rescan", { progress: 0 });
    expect(s.cancelable).toBe(false);
    const h = view(s);
    expect(h).not.toContain("Отменить проверку");
    expect(h).toContain("отменить нельзя");
  });

  it("если отмену отклонила служба — кнопка пропадает, объяснение остаётся", () => {
    let s = run(idleWithOld, "scan_running", "poll", { progress: 10 });
    expect(view(s)).toContain("Отменить проверку");
    s = run(s, "scan_running", "cancel", { progress: 12 });
    expect(s.cancelable).toBe(false);
    expect(s.notice).toBe("not_cancelable");
    expect(view(s)).not.toContain("Отменить проверку");
  });

  it("проверку мог запустить другой пользователь: экран подхватывает идущую проверку", () => {
    const s = run(idleWithOld, "scan_running", "poll", { progress: 30 });
    expect(s.running).toBe(true);
    expect(view(s)).toContain("30%");
  });

  it("too_often: повторить можно примерно через минуту, прежний отчёт остаётся", () => {
    const s = run(idleWithOld, "too_often", "rescan");
    expect(s.running).toBe(false);
    expect(s.load).toEqual({ kind: "report", report: OLD });
    expect(view(s)).toContain("примерно через минуту");
  });

  it("упавшая проверка: текст без «всё в порядке», прежний отчёт с датой", () => {
    const s = run(idleWithOld, "scan_failed", "poll", { report: OLD });
    const h = view(s);
    expect(h).toContain("не завершилась из-за ошибки");
    expect(h).toContain("прежний отчёт от");
  });

  it("упавшая проверка без прежнего отчёта — нет отчёта, а не «чисто»", () => {
    const s = run(INITIAL, "scan_failed", "poll");
    expect(s.load).toEqual({ kind: "none" });
    expect(view(s)).not.toMatch(/из 100|проблем не найдено/);
  });

  it("отменять нечего", () => {
    const s = run(idleWithOld, "not_running", "cancel");
    expect(s.notice).toBe("nothing_to_cancel");
    expect(view(s)).toContain("нечего отменять");
  });

  it("служба пропала или канал чужой: отчёта и прогресса нет, состояние неизвестно", () => {
    // Без идущей проверки сбой сразу даёт «неизвестно»; во время проверки — после предела повторов (см. ниже).
    for (const st of ["unavailable", "foreign"] as const) {
      const s = run(idleWithOld, st, "poll");
      expect(s.running).toBe(false);
      expect(s.load.kind).toBe(st);
      expect(view(s)).toContain("неизвестно");
    }
    expect(step(idleWithOld, null, "poll").load).toEqual({ kind: "error" });
    let s = run(idleWithOld, "scan_running", "poll", { progress: 50 });
    for (let i = 0; i <= MAX_LOST; i++) s = step(s, null, "poll");
    expect(s.load).toEqual({ kind: "error" });
  });
});

describe("итог", () => {
  it("урезанный отчёт: видно, что показано не всё", () => {
    const h = view({ ...INITIAL, load: { kind: "report", report: report({ truncated: true }) } });
    expect(h).toContain("Показано не всё");
    expect(view(idleWithOld)).not.toContain("Показано не всё");
  });

  it("следующий шаг — «что сделать» главной проблемы из ru.json, без автоисправлений", () => {
    const r = report({
      status: "risk",
      findings: [{ rule_id: "DEF-001", severity: "high", points: 30, subject_label: "defender_passive" }],
    });
    const v = buildView(r);
    expect(v.next.text).toBe(v.problems[0].todo);
    const h = view({ ...INITIAL, load: { kind: "report", report: r } });
    expect(h).toContain("Следующий шаг");
    expect(h).toContain("ничего не изменяет");
  });

  it("проблем нет, но проверено не всё: следующий шаг — перепроверить, а не «всё хорошо»", () => {
    const v = buildView(report({ checked_components: ["defender"] }));
    expect(v.next.text).toContain("Запустите проверку ещё раз");
  });

  it("HKCU: пользовательская автозагрузка и программы — «не проверено»", () => {
    expect(view(idleWithOld)).toMatch(/HKCU[^<]*не проверено/);
  });
});

describe("долгая проверка, неполная сеть, урезание", () => {
  it("проверка идёт дольше двух минут — видно предупреждение и что делать", () => {
    let s = run(idleWithOld, "scan_started", "rescan", { progress: 0 });
    expect(view(s)).not.toContain("необычно долго");
    for (let i = 0; i < SLOW_TICKS; i++) s = run(s, "scan_running", "poll", { progress: 5 });
    const h = view(s);
    expect(h).toContain("необычно долго");
    expect(h).toContain("Безопасность Windows");
    s = run(s, "report", "poll", { report: OLD });
    expect(view(s)).not.toContain("необычно долго");
  });

  it("сеть неполная — сказано прямо и понятно; проверенная — без оговорки", () => {
    const part = report({ checked_components: ["defender"], incomplete_components: ["network", "process"] });
    const net = buildView(part).components.find((c) => c.id === "network")!;
    expect(net.text).toBe("проверено не полностью");
    expect(net.note).toContain("служба не видит");
    expect(view({ ...INITIAL, load: { kind: "report", report: part } })).toContain("«чисто» здесь не значит «безопасно»");
    const full = report({ checked_components: ["defender", "network"] });
    expect(buildView(full).components.find((c) => c.id === "network")!.note).toBeUndefined();
  });

  it("программы под службой: «проверено» не пишется, HKCU — «не проверено»", () => {
    const h = view(idleWithOld);
    expect(h).not.toMatch(/Установленные программы: <span[^>]*>проверено</);
    expect(h).toMatch(/HKCU[^<]*не проверено/);
  });
});

describe("сбой опроса во время идущей проверки", () => {
  it("идёт → сбой → снова идёт → отчёт: экран не сдаётся", () => {
    let s = run(idleWithOld, "scan_running", "poll", { progress: 30 });
    s = run(s, "unavailable", "poll");
    expect(s.running).toBe(true);
    expect(s.lost).toBe(1);
    expect(s.progress).toBe(30);
    expect(view(s)).toContain("Состояние проверки неизвестно");
    expect(view(s)).toContain("попытка 1");
    s = step(s, null, "poll"); // ответ не разобран — тоже сбой
    expect(s.running).toBe(true);
    expect(s.lost).toBe(2);
    s = run(s, "scan_running", "poll", { progress: 55 });
    expect(s.lost).toBe(0);
    expect(view(s)).not.toContain("Состояние проверки неизвестно");
    s = run(s, "report", "poll", { report: OLD });
    expect(s.running).toBe(false);
    expect(s.load).toEqual({ kind: "report", report: OLD });
  });

  it("предел повторов: после MAX_LOST сбоев — честное «неизвестно» и опрос прекращается", () => {
    let s = run(idleWithOld, "scan_running", "poll", { progress: 30 });
    for (let i = 0; i < MAX_LOST; i++) {
      s = run(s, "unavailable", "poll");
      expect(s.running).toBe(true);
    }
    s = run(s, "unavailable", "poll");
    expect(s.running).toBe(false);
    expect(s.load.kind).toBe("unavailable");
  });

  it("foreign — тревога: повторов нет", () => {
    const s = run(run(idleWithOld, "scan_running", "poll", { progress: 30 }), "foreign", "poll");
    expect(s.running).toBe(false);
    expect(s.load.kind).toBe("foreign");
  });

  it("сбой без идущей проверки не запускает повторы", () => {
    const s = run(idleWithOld, "unavailable", "poll");
    expect(s.running).toBe(false);
    expect(s.load.kind).toBe("unavailable");
  });
});
