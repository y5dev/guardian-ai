import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ScanReport } from "../../../packages/shared-types/src/generated";
import { report } from "./fixtures";
import { Dashboard } from "./pages";
import { buildView, formatReportTime } from "./report";
import { exchange, INITIAL, MAX_LOST, needsRefresh, SLOW_TICKS, parseReply, step, type Action, type Reply, type Screen } from "./service";

const svc = { text: "работает", alarm: false };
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

  it("сводка Defender необязательна: отчёт без неё (старый) и с ней принимаются как есть (T-0137)", () => {
    expect(OLD.defender_summary).toBeUndefined();
    expect(parseReply({ state: "report", report: OLD })?.report).toBe(OLD);
    const withSummary = report({ defender_summary: { realtime: "on", signature_age_days: 1 } });
    expect(parseReply({ state: "report", report: withSummary })?.report?.defender_summary).toEqual({
      realtime: "on",
      signature_age_days: 1,
    });
  });
});

describe("переходы экрана", () => {
  it("окно первой проверки предупреждает о поддельных сообщениях от имени Guardian (УГ-17)", () => {
    expect(view({ ...INITIAL, load: { kind: "none" } })).toContain(
      "Guardian не просит скачать или запустить файл по ссылке, с сайта или из уведомления: такое сообщение поддельное. " +
        "Исправления запускаются только из окна Guardian, а обновление — только из окна Guardian или установщиком, который вы сами скачали из " +
        "официального источника.",
    );
  });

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
    expect(h).toContain(`прежний отчёт от ${formatReportTime(OLD.generated_at)}`);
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

  it("T-0144: сбой проверки — первая проблема: следующий шаг советует полную проверку при повторе", () => {
    const advice = "Если сбой повторится, запустите полную проверку Microsoft Defender или установленного антивируса.";
    const next = (rule_id: string, component: "defender" | "firewall" | "windows_update" | "autostart" | "network" | "program") =>
      buildView(report({ status: "attention", findings: [{ rule_id, severity: "medium", points: 10, component }] })).next.text;
    expect(next("CHK-001", "defender")).toContain(advice);
    expect(next("CHK-002", "firewall")).toContain(advice);
    expect(next("CHK-003", "autostart")).toContain(advice);
    expect(next("CHK-004", "windows_update")).toContain(advice);
    expect(next("NET-003", "network")).not.toContain("Если сбой повторится");
    expect(next("CHK-101", "program")).not.toContain("Если сбой повторится");
  });

  it("проблем нет, но проверено не всё: следующий шаг — перепроверить, а не «всё хорошо»", () => {
    const v = buildView(report({ checked_components: ["defender"] }));
    expect(v.next.text).toContain("службе недоступна");
    expect(v.next.text).toContain("повторная проверка этого не изменит");
    expect(v.next.text).toContain("Безопасность Windows");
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

const STALE = "новой полной проверки он не отражает";

describe("прежний отчёт не выглядит текущим", () => {
  it("отмена, затем too_often: пометка и сообщение об отмене остаются", () => {
    let s = run(idleWithOld, "scan_canceled", "poll", { report: OLD });
    s = run(s, "too_often", "rescan");
    expect(s.notice).toBe("too_often");
    const h = view(s);
    expect(h).toContain(STALE);
    expect(h).toContain("Проверка отменена");
    expect(h).toContain("примерно через минуту");
    expect(h).not.toContain("Срочных действий нет");
  });

  it("сбой, затем too_often: то же", () => {
    let s = run(idleWithOld, "scan_failed", "poll", { report: OLD });
    s = run(s, "too_often", "rescan");
    const h = view(s);
    expect(h).toContain(STALE);
    expect(h).toContain("не завершилась из-за ошибки");
    expect(h).toContain("примерно через минуту");
  });

  it("too_often и not_running запрашивают отчёт один раз и сохраняют уведомление (refresh)", () => {
    expect(needsRefresh({ state: "too_often" })).toBe(true);
    expect(needsRefresh({ state: "not_running" })).toBe(true);
    for (const st of ["report", "scan_running", "scan_started", "scan_canceled", "scan_failed", "unavailable"] as const)
      expect(needsRefresh({ state: st })).toBe(false);
    expect(needsRefresh(null)).toBe(false);
  });

  it("отмена, когда проверка уже закончилась: после not_running на экране новый отчёт и уведомление", () => {
    let s = run(idleWithOld, "scan_running", "poll", { progress: 90 });
    const fresh = report({ report_id: "33333333-3333-4333-8333-333333333333", generated_at: "2026-12-21T09:00:00Z" });
    s = run(s, "not_running", "cancel");
    expect(s.notice).toBe("nothing_to_cancel");
    s = run(s, "report", "refresh", { report: fresh });
    expect(s.running).toBe(false);
    expect(s.load).toEqual({ kind: "report", report: fresh });
    const h = view(s);
    expect(h).toContain("нечего отменять");
    expect(h).toContain(`Отчёт от ${formatReportTime(fresh.generated_at)}`);
    expect(h).not.toContain(STALE);
  });

  it("too_often, когда новую проверку провёл другой пользователь: свежий отчёт и уведомление", () => {
    let s = run(idleWithOld, "too_often", "rescan");
    const fresh = report({ report_id: "44444444-4444-4444-8444-444444444444", generated_at: "2026-12-21T09:30:00Z" });
    s = run(s, "report", "refresh", { report: fresh });
    expect(s.load).toEqual({ kind: "report", report: fresh });
    const h = view(s);
    expect(h).toContain("примерно через минуту");
    expect(h).toContain(`Отчёт от ${formatReportTime(fresh.generated_at)}`);
    expect(h).not.toContain(STALE);
  });

  it("refresh не стирает уведомление, даже если отчёт ещё нет", () => {
    const s = run(run(INITIAL, "too_often", "rescan"), "no_report", "refresh");
    expect(s.notice).toBe("too_often");
  });

  it("«Срочных действий нет» — только для текущего неурезанного отчёта", () => {
    const all = ["defender", "firewall", "smartscreen", "windows_update", "autostart", "program", "process", "network"] as const;
    const text = (o: Partial<ScanReport>, stale = false) => buildView(report({ checked_components: [...all], ...o }), stale).next.text;
    expect(text({})).toContain("В проверенном срочных действий не найдено");
    expect(text({})).toContain("программы, процессы и автозагрузка из профиля пользователя");
    expect(text({}, true)).toContain("прежний отчёт");
    expect(text({ truncated: true })).toContain("Показано не всё");
    expect(text({ other_account_data: true })).toContain("Проверено не всё");
    // Сеть не проверена — это не «чисто».
    expect(buildView(report()).next.text).not.toContain("Срочных действий нет");
  });

  it("старой фразы «Срочных действий нет» в интерфейсе нет", () => {
    const all = ["defender", "firewall", "smartscreen", "windows_update", "autostart", "program", "process", "network"] as const;
    const h = view({ ...idleWithOld, load: { kind: "report", report: report({ checked_components: [...all] }) } });
    expect(h).toContain("В проверенном срочных действий не найдено");
    expect(h).not.toContain("Срочных действий нет");
    for (const f of ["report.ts", "pages.tsx", "App.tsx"])
      expect(readFileSync(new URL(`./${f}`, import.meta.url), "utf8")).not.toContain("Срочных действий нет");
  });

  it("неполнота по причине «профиль не читается»: честный текст без совета повторить проверку", () => {
    const f = (component: "autostart" | "program" | "defender") => ({ rule_id: "CHK-101", severity: "info" as const, points: 0, component });
    const gap = (component: "autostart" | "program", reason: "user_profile_unread" | "source_unread" | "limit_reached") => ({ component, reason });
    for (const c of ["autostart", "program"] as const) {
      const v = buildView(report({ findings: [f(c)], incomplete_components: [c], incomplete_reasons: [gap(c, "user_profile_unread")], checked_components: ["defender"] }));
      expect(v.next.text).toContain("пока не проверяются: это ограничение версии");
      expect(v.next.text).not.toMatch(/запустите проверку|ещё раз|снова/i);
      // Текст не знает, что причина единственная для компьютера в целом: этих утверждений в нём нет.
      expect(v.next.text).not.toContain("а не проблема компьютера");
      expect(v.next.text).not.toContain("Повторять проверку не нужно");
    }
  });

  it("неполнота по другой причине: текста о профиле нет, даже у autostart/program", () => {
    const f = (component: "autostart" | "program" | "defender") => ({ rule_id: "CHK-101", severity: "info" as const, points: 0, component });
    for (const reason of ["source_unread", "limit_reached"] as const) {
      const r = report({ findings: [f("program")], incomplete_components: ["program"], incomplete_reasons: [{ component: "program", reason }], checked_components: ["defender"] });
      expect(buildView(r).next.text).not.toContain("ограничение версии");
    }
    // Без указанной причины (и у другого компонента) — тоже общий текст.
    expect(buildView(report({ findings: [f("autostart")], incomplete_components: ["autostart"], checked_components: ["defender"] })).next.text).not.toContain("ограничение версии");
    expect(buildView(report({ findings: [f("defender")], incomplete_components: ["defender"], checked_components: ["defender"] })).next.text).not.toContain("ограничение версии");
  });

  it("у компонента две причины (профиль и раздел): текст о профиле не скрывает вторую", () => {
    const r = report({
      findings: [{ rule_id: "CHK-101", severity: "info", points: 0, component: "program" }],
      incomplete_components: ["program"],
      incomplete_reasons: [{ component: "program", reason: "user_profile_unread" }, { component: "program", reason: "source_unread" }],
      checked_components: ["defender"],
    });
    const t = buildView(r).next.text;
    expect(t).toContain("пока не проверяются");
    expect(t).toContain("Посмотрите состояние вручную");
  });

  it("сброс базы мониторинга: сказано, что список начат заново и прежние изменения неизвестны", () => {
    const text = (reasons: ("baseline_reset" | "user_profile_unread" | "source_unread")[]) =>
      buildView(
        report({
          findings: [{ rule_id: "CHK-101", severity: "info", points: 0, component: "program" }],
          incomplete_components: ["program"],
          incomplete_reasons: reasons.map((reason) => ({ component: "program" as const, reason })),
          checked_components: ["defender"],
        }),
      ).next.text;
    const RESET = "Список изменений начат заново: прежние изменения неизвестны.";
    const alone = text(["baseline_reset"]);
    expect(alone).toContain(RESET);
    expect(alone).not.toContain("ограничение версии");
    expect(alone).not.toContain("Посмотрите состояние вручную");
    // Вместе с другими причинами их тексты остаются.
    expect(text(["user_profile_unread", "baseline_reset"])).toContain("ограничение версии");
    expect(text(["user_profile_unread", "baseline_reset"])).toContain(RESET);
    expect(text(["user_profile_unread", "baseline_reset"])).not.toContain("Посмотрите состояние вручную");
    expect(text(["source_unread", "baseline_reset"])).toContain("Посмотрите состояние вручную");
    expect(text(["source_unread", "baseline_reset"])).toContain(RESET);
  });

  it("пока новая проверка идёт, у прежнего отчёта совет «Дождитесь конца проверки»", () => {
    const s = run(idleWithOld, "scan_started", "rescan", { progress: 5 });
    const h = view(s);
    expect(h).toContain("Дождитесь конца проверки");
    expect(h).not.toContain("Запустите проверку ещё раз");
    // Проверка не идёт (отменена): совет прежний.
    const done = view(run(s, "scan_canceled", "poll", { report: OLD }));
    expect(done).toContain("Запустите проверку ещё раз");
    expect(done).not.toContain("Дождитесь конца проверки");
  });
});

describe("повторный запрос latest_report (exchange, им пользуется App)", () => {
  const go = async (first: Reply | null, again: Reply | null) => {
    const calls: string[] = [];
    const seen: Screen[] = [];
    await exchange(
      async () => first,
      "rescan",
      (f) => seen.push(f(INITIAL)),
      async () => (calls.push("latest_report"), again),
    );
    return { calls, seen };
  };

  it("too_often и not_running: ровно один повторный запрос", async () => {
    for (const st of ["too_often", "not_running"] as const) {
      const r = await go({ state: st }, { state: "scan_running", progress: 1 });
      expect(r.calls).toEqual(["latest_report"]);
      expect(r.seen).toHaveLength(2);
    }
  });

  it("повтор не зацикливается, даже если он снова too_often", async () => {
    const r = await go({ state: "too_often" }, { state: "too_often" });
    expect(r.calls).toHaveLength(1);
  });

  it("остальные ответы и null: повторного запроса нет", async () => {
    for (const first of [{ state: "report", report: OLD }, { state: "scan_started", progress: 0 }, null] as (Reply | null)[])
      expect((await go(first, null)).calls).toHaveLength(0);
  });

  it("App.tsx вызывает exchange, а не свой цикл", () => {
    const src = readFileSync(new URL("./App.tsx", import.meta.url), "utf8");
    expect(src).toContain("exchange(");
    expect(src).not.toContain("needsRefresh");
  });
});
