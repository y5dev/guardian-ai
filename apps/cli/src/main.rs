//! `guardian` — консольный прототип диагностики (T-0012): собирает состояние защиты, строит отчёт и печатает его
//! простым языком. Запускается обычным пользователем (не службой), без сети, без повышения прав, ничего не
//! исправляет: подсказки — только текстом. JSON-отчёт сохраняется в каталог пользователя, не в каталог службы.
// data-inventory: DI-011 (docs/DATA_INVENTORY.md)

use guardian_agent::clock::now;
use guardian_agent::report_store::ReportStore;
use guardian_rules_engine::report::{
    build_report, ReportInput, Weights, RULE_INCOMPLETE, RULE_NOT_CHECKED,
};
use guardian_rules_engine::Engine;
use guardian_shared_types::{
    Component, InfectionAssessment, ReportStatus, ScanReport, SecurityEvent, Severity,
};
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::PathBuf;
use std::time::SystemTime;

/// Коды возврата (описаны в README).
const EXIT_OK: i32 = 0;
const EXIT_ERROR: i32 = 1;
const EXIT_PARTIAL: i32 = 2;
const EXIT_USAGE: i32 = 3;
/// Отчёт получен, но статус «риск» или есть признаки заражения: скрипт не должен читать это как «безопасно».
const EXIT_RISK: i32 = 4;
/// Запущено с повышенным токеном: CLI повышение не нужно, работать отказывается.
const EXIT_ELEVATED: i32 = 5;

/// Сколько главных проблем показывать; остальные — только в JSON.
const TOP: usize = 5;
/// Предел длины недоверенного текста в выводе.
const MAX_TEXT: usize = 60;
/// Предел совета из `ru.json` (в тексты там тот же лимит 400 символов).
const MAX_HINT: usize = 400;

/// Компоненты, чью проверку CLI обязан показать: без отметки «проверен» компонент — «не проверен».
const SHOWN: [(Component, &str); 7] = [
    (Component::Defender, "Защитник Windows (Defender)"),
    (Component::Firewall, "Брандмауэр"),
    (Component::WindowsUpdate, "Обновления Windows"),
    (Component::Autostart, "Автозагрузка"),
    (Component::Program, "Установленные программы"),
    (Component::Process, "Запущенные процессы"),
    (Component::Network, "Сетевые соединения"),
];

/// Компоненты, по которым сейчас только получен список, а правил анализа нет: «проверено» про них — неправда
/// (пользователь прочтёт «вредных нет»). Показываются честно.
const LIST_ONLY: [Component; 2] = [Component::Program, Component::Process];

/// Строка статуса компонента для вывода.
fn status_text(r: &ScanReport, c: Component) -> &'static str {
    if r.checked_components().contains(&c) {
        if LIST_ONLY.contains(&c) {
            "список получен, анализ пока не выполняется"
        } else {
            "проверено"
        }
    } else if r.incomplete_components().contains(&c) {
        if LIST_ONLY.contains(&c) {
            "список получен не полностью"
        } else {
            "проверено не полностью"
        }
    } else {
        "не проверено"
    }
}

/// Недоверенный текст (имена, издатели, пути) — как данные: без управляющих и форматирующих символов, с лимитом.
fn safe(s: &str) -> String {
    safe_max(s, MAX_TEXT)
}

fn safe_max(s: &str, max: usize) -> String {
    let t: String = s
        .chars()
        .map(|c| {
            let bad = c.is_control()
                || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}');
            if bad {
                '?'
            } else {
                c
            }
        })
        .take(max + 1)
        .collect();
    if t.chars().count() > max {
        format!("{}…", t.chars().take(max).collect::<String>())
    } else {
        t
    }
}

/// UUID v4 из случайных ключей `RandomState` (их задаёт ОС); идентификатор не секрет.
#[cfg_attr(not(windows), allow(dead_code))] // на других ОС используется только в тестах
fn uuid_v4() -> String {
    let h = |n: u8| {
        let mut x = RandomState::new().build_hasher();
        x.write_u8(n);
        x.finish()
    };
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&h(0).to_le_bytes());
    b[8..].copy_from_slice(&h(1).to_le_bytes());
    b[6] = b[6] & 0x0f | 0x40;
    b[8] = b[8] & 0x3f | 0x80;
    let x: String = b.iter().map(|v| format!("{v:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &x[..8],
        &x[8..12],
        &x[12..16],
        &x[16..20],
        &x[20..]
    )
}

fn component_name(c: Component) -> &'static str {
    SHOWN
        .iter()
        .find(|(x, _)| *x == c)
        .map_or("Другое", |(_, n)| n)
}

fn severity_name(s: Severity) -> &'static str {
    match s {
        Severity::Info => "к сведению",
        Severity::Low => "низкая",
        Severity::Medium => "средняя",
        Severity::High => "высокая",
        Severity::Critical => "критическая",
    }
}

fn rank(s: Severity) -> u8 {
    match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

/// Что сделать вручную: `todo` правила из `explanations/ru.json` (через движок). Для служебных кодов без правила
/// (неизвестный код) — честный общий ответ без причины, не «всё в порядке». Программа ничего не меняет.
fn hint(engine: &Engine, rule_id: &str) -> String {
    let t = engine
        .todo(rule_id)
        .unwrap_or_else(|| "Состояние проверить не удалось, посмотрите его вручную.".into());
    safe_max(&t, MAX_HINT)
}

/// Отчёт неполный: какой-то из показываемых компонентов не проверен целиком (код возврата «частично»).
fn is_partial(r: &ScanReport) -> bool {
    SHOWN
        .iter()
        .any(|(c, _)| !r.checked_components().contains(c))
}

struct Problem {
    severity: Severity,
    points: u32,
    title: String,
    reason: String,
    rule_id: String,
    object: Option<String>,
}

fn problems(r: &ScanReport, engine: &Engine) -> Vec<Problem> {
    let by_event: Vec<_> = engine.evaluate(r);
    let event =
        |id: &str| -> Option<&SecurityEvent> { r.events().iter().find(|e| e.event_id() == id) };
    let mut out: Vec<Problem> = r
        .findings()
        .iter()
        .map(|f| {
            let ev = f.event_id().and_then(event);
            let found = by_event
                .iter()
                .find(|b| b.rule_id == f.rule_id() && Some(b.event_id.as_str()) == f.event_id());
            let comp = f.component().map_or("компонент", component_name);
            let (title, reason) = match (found, f.rule_id()) {
                (Some(b), _) => (b.title.clone(), b.reason.clone()),
                (None, RULE_NOT_CHECKED) => (
                    format!("Не проверено: {comp}"),
                    "Не удалось получить состояние. Это не значит «в порядке» — состояние неизвестно.".into(),
                ),
                (None, RULE_INCOMPLETE) => (
                    format!("Проверено не полностью: {comp}"),
                    "Часть данных прочитать не удалось, поэтому полной картины нет.".into(),
                ),
                (None, _) => (format!("Находка {}", safe(f.rule_id())), "Подробности — в JSON-отчёте.".into()),
            };
            // Имя объекта — данные из системы; нашу метку subject (`defender_passive` и т. п.) за объект не выдаём. «Не удалось проверить» — не метка, а вид события `EventKind::CheckFailed`.
            let object = ev
                .filter(|_| f.subject_label().is_none())
                .and_then(|e| e.subject())
                .map(|s| safe(s.name()));
            Problem {
                severity: f.severity(),
                points: f.points(),
                title,
                reason,
                rule_id: f.rule_id().to_owned(),
                object,
            }
        })
        .collect();
    out.sort_by_key(|p| std::cmp::Reverse((rank(p.severity), p.points)));
    out
}

fn render(r: &ScanReport, engine: &Engine, json: &str) -> String {
    use std::fmt::Write;
    let mut o = String::new();
    let infected = r.infection_assessment() == InfectionAssessment::IndicatorsFound;
    let verdict = match r.status() {
        ReportStatus::Ok => "Среди проверенного проблем не найдено.",
        ReportStatus::Attention => "Есть, на что обратить внимание.",
        ReportStatus::Risk => "Защита компьютера под риском.",
    };
    let _ = writeln!(o, "Guardian AI — диагностика защиты Windows\n");
    if infected {
        let _ = writeln!(o, "ВНИМАНИЕ: найдены признаки заражения.");
    }
    let _ = writeln!(o, "{verdict}");
    let _ = writeln!(
        o,
        "Оценка состояния защиты: {} из 100 (начальная версия оценки).",
        r.score()
    );
    if infected {
        let _ = writeln!(o, "Заражение: найдены признаки (отдельно от оценки).");
    } else {
        let _ = writeln!(
            o,
            "Заражение: проверка на заражение не выполнялась — это не «чисто»."
        );
    }
    let _ = writeln!(o, "\nЧто проверено:");
    for (c, name) in SHOWN {
        let s = status_text(r, c);
        let _ = writeln!(o, "  - {name}: {s}");
    }
    let _ = writeln!(
        o,
        "  Пользовательская автозагрузка и программы текущего пользователя CLI не собирает."
    );
    if r.truncated() == Some(true) {
        let _ = writeln!(
            o,
            "  Отчёт урезан: событий или находок больше предела, показаны самые серьёзные; оценка посчитана по всем."
        );
    }
    let all = problems(r, engine);
    if all.is_empty() {
        let _ = writeln!(o, "\nПроблем в проверенном не найдено.");
    } else {
        let _ = writeln!(o, "\nГлавные проблемы:");
        for (i, p) in all.iter().take(TOP).enumerate() {
            let _ = write!(
                o,
                "{}. {} (важность: {}, {})",
                i + 1,
                p.title,
                severity_name(p.severity),
                p.rule_id
            );
            if let Some(n) = &p.object {
                let _ = write!(o, " — объект: {n}");
            }
            let _ = writeln!(
                o,
                "\n   Почему: {}\n   Что сделать вручную: {}",
                p.reason,
                hint(engine, &p.rule_id)
            );
        }
        if all.len() > TOP {
            let _ = writeln!(o, "…и ещё {} — в JSON-отчёте.", all.len() - TOP);
        }
    }
    let _ = writeln!(
        o,
        "\nJSON-отчёт: {json}\nПрограмма ничего не изменяет на компьютере."
    );
    o
}

#[cfg(windows)]
fn collect(now: &str) -> Result<ReportInput, String> {
    use guardian_agent::{
        anonymize::Identity, autostart, defender, firewall, network, process, programs,
        security_center, windows_update,
    };
    use security_center::Kind;
    let com =
        guardian_agent::com::init().map_err(|_| "не удалось включить защиту COM".to_owned())?;
    let mut events = Vec::new();
    let (mut checked, mut incomplete) = (Vec::new(), Vec::new());
    let err = |_| "не удалось собрать событие".to_owned();

    // Сторонние антивирус и брандмауэр засчитываются только с подтверждённой активностью (оценка — в агенте).
    let wsc = security_center::collect(com, &Identity::from_system());
    let host = security_center::host();
    let d = defender::collect(com);
    if d.is_ok() {
        checked.push(Component::Defender);
    }
    events.extend(
        match d {
            Ok(s) => s.to_events_with(wsc.third_party(Kind::Antivirus), host, now, uuid_v4),
            Err(e) => defender::events_from_check(Err(e), now, uuid_v4),
        }
        .map_err(err)?,
    );

    let f = firewall::collect(com);
    checked.push(Component::Firewall);
    events.extend(
        f.to_events_with(wsc.third_party(Kind::Firewall), now, uuid_v4)
            .map_err(err)?,
    );

    windows_update::report_part(windows_update::collect(), now, uuid_v4)
        .map_err(err)?
        .merge_into(&mut events, &mut checked, &mut incomplete);

    // Первый снимок — базовая линия: «новых» записей нет, есть только «не удалось прочитать источник».
    let snap = autostart::collect();
    let (e, c, i) = (&mut events, &mut checked, &mut incomplete);
    autostart::diff_events(None, &snap, now, &Identity::from_system(), uuid_v4)
        .map_err(err)?
        .merge_into(e, c, i);

    // Программы и процессы: `Err` → check_failed, неполный перечень → «неполно» (общая логика — agent::part).
    programs::report_part(programs::collect(), now, uuid_v4)
        .map_err(err)?
        .merge_into(e, c, i);
    // Соединения привязываются к процессам по PID; пути процессов не видны (LocalService) → «неполно», не «чисто».
    let ident = Identity::from_system();
    let procs = process::collect(&ident);
    let net = match &procs {
        Ok(list) => network::scan(list, &mut std::collections::HashSet::new()),
        Err(_) => Err(std::io::Error::other("нет списка процессов")),
    };
    let hidden = procs.as_ref().is_ok_and(|l| process::is_incomplete(l));
    network::report_part(net, hidden, now, &ident, uuid_v4)
        .map_err(err)?
        .merge_into(e, c, i);
    process::report_part(procs, now, uuid_v4)
        .map_err(err)?
        .merge_into(e, c, i);
    Ok(ReportInput {
        report_id: uuid_v4(),
        generated_at: now.to_owned(),
        events,
        checked,
        incomplete,
        defender_summary: None,
    })
}

#[cfg(not(windows))]
fn collect(_now: &str) -> Result<ReportInput, String> {
    Err("диагностика работает только в Windows".into())
}

/// Каталог для JSON: `--out` или `%LOCALAPPDATA%\GuardianAI\cli`. Каталог службы запрещён.
fn out_dir(arg: Option<String>) -> Result<PathBuf, String> {
    let dir = match arg {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(
            std::env::var_os("LOCALAPPDATA")
                .ok_or("не задан LOCALAPPDATA: укажите --out <каталог>")?,
        )
        .join("GuardianAI")
        .join("cli"),
    };
    let norm = |p: &std::path::Path| {
        p.to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_lowercase()
    };
    if norm(&dir) == norm(&ReportStore::default_dir()) {
        return Err("каталог службы для CLI закрыт: укажите другой --out".into());
    }
    Ok(dir)
}

fn run(args: &[String]) -> i32 {
    let mut out = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--out" => match it.next() {
                Some(v) if out.is_none() => out = Some(v.clone()),
                _ => return usage(),
            },
            "--help" | "-h" => {
                println!("{HELP}");
                return EXIT_OK;
            }
            _ => return usage(),
        }
    }
    if let Some((code, msg)) = elevation_gate(is_elevated()) {
        eprintln!("Ошибка: {msg}");
        return code;
    }
    let dir = match out_dir(out) {
        Ok(d) => d,
        Err(e) => return fail(&e),
    };
    let t = now();
    let report = collect(&t).and_then(|i| {
        build_report(&Engine::builtin(), &Weights::builtin(), i)
            .map_err(|_| "отчёт не прошёл проверку схемы".to_owned())
    });
    let report = match report {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let saved = std::fs::create_dir_all(&dir).and_then(|()| ReportStore::new(&dir).save(&report));
    // Срок хранения — 90 дней (DI-011): удаляются только наши `report-<uuid>.json` старше срока.
    if saved.is_ok() {
        let _ = ReportStore::new(&dir).prune(SystemTime::now());
    }
    let shown = saved
        .as_ref()
        .map_or_else(|_| "не сохранён".to_owned(), |p| p.display().to_string());
    print!("{}", render(&report, &Engine::builtin(), &shown));
    if saved.is_err() {
        eprintln!("Ошибка: не удалось сохранить JSON-отчёт.");
        return EXIT_ERROR;
    }
    exit_code(&report)
}

/// Код по отчёту: «риск» и признаки заражения важнее неполноты — их нельзя прочитать как «безопасно».
fn exit_code(r: &ScanReport) -> i32 {
    if r.status() == ReportStatus::Risk
        || r.infection_assessment() == InfectionAssessment::IndicatorsFound
    {
        EXIT_RISK
    } else if is_partial(r) {
        EXIT_PARTIAL
    } else {
        EXIT_OK
    }
}

/// Решение по токену: `None` — не удалось определить (отказ, как и при повышенном).
fn elevation_gate(elevated: Option<bool>) -> Option<(i32, &'static str)> {
    match elevated {
        Some(false) => None,
        Some(true) => Some((EXIT_ELEVATED, "запущено с правами администратора. Диагностике они не нужны и отчёт получился бы не таким, как у обычного пользователя. Запустите её в обычном окне.")),
        None => Some((EXIT_ERROR, "не удалось определить, с какими правами запущена программа.")),
    }
}

#[cfg(windows)]
fn is_elevated() -> Option<bool> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    // SAFETY: токен открывается на чтение для своего процесса и закрывается; буфер — структура нужного размера.
    unsafe {
        let mut tok = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return None;
        }
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            tok,
            TokenElevation,
            (&mut e as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(tok);
        (ok != 0).then_some(e.TokenIsElevated != 0)
    }
}

#[cfg(not(windows))]
fn is_elevated() -> Option<bool> {
    Some(false)
}

const HELP: &str = "guardian [--out <каталог>]\n  Диагностика защиты Windows; ничего не изменяет.\n  --out  куда сохранить JSON (по умолчанию %LOCALAPPDATA%\\GuardianAI\\cli)\nКоды возврата: 0 — готово, 1 — ошибка, 2 — частичный результат, 3 — неверные аргументы, 4 — риск или признаки заражения, 5 — запущено с правами администратора.";

fn usage() -> i32 {
    eprintln!("{HELP}");
    EXIT_USAGE
}

fn fail(msg: &str) -> i32 {
    eprintln!("Ошибка: {msg}");
    EXIT_ERROR
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(&args));
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_agent::anonymize::{event, Identity, RawSubject};
    use guardian_agent::clock::utc;
    use guardian_shared_types::{EventKind, IncompleteReason};

    fn ev(kind: EventKind, c: Component, s: Severity, name: &str) -> SecurityEvent {
        let subj = RawSubject {
            name: name.into(),
            publisher: None,
            path: None,
        };
        event(
            uuid_v4(),
            "2026-12-20T10:00:00Z".into(),
            kind,
            c,
            s,
            Some(subj),
            &Identity::default(),
        )
        .unwrap()
    }

    fn build(events: Vec<SecurityEvent>, checked: Vec<Component>) -> ScanReport {
        let i = ReportInput {
            report_id: uuid_v4(),
            generated_at: "2026-12-20T10:05:00Z".into(),
            events,
            checked,
            incomplete: vec![],
            defender_summary: None,
        };
        build_report(&Engine::builtin(), &Weights::builtin(), i).unwrap()
    }

    fn all() -> Vec<Component> {
        SHOWN.iter().map(|(c, _)| *c).collect()
    }

    #[test]
    fn incomplete_list_only_says_list_not_check() {
        let i = ReportInput {
            report_id: uuid_v4(),
            generated_at: "2026-12-20T10:05:00Z".into(),
            events: vec![],
            checked: vec![Component::Defender],
            incomplete: vec![
                (Component::Process, IncompleteReason::SourceUnread),
                (Component::Defender, IncompleteReason::SourceUnread),
            ],
            defender_summary: None,
        };
        let r = build_report(&Engine::builtin(), &Weights::builtin(), i).unwrap();
        assert_eq!(
            status_text(&r, Component::Process),
            "список получен не полностью"
        );
        assert_eq!(
            status_text(&r, Component::Defender),
            "проверено не полностью"
        );
    }

    /// T-0095: неполная автозагрузка видна в выводе и не выдана за «проверено».
    #[test]
    fn incomplete_autostart_is_shown_in_output() {
        let i = ReportInput {
            report_id: uuid_v4(),
            generated_at: "2026-12-20T10:05:00Z".into(),
            events: vec![],
            checked: all(),
            incomplete: vec![
                (Component::Autostart, IncompleteReason::UserProfileUnread),
                (Component::Program, IncompleteReason::UserProfileUnread),
            ],
            defender_summary: None,
        };
        let r = build_report(&Engine::builtin(), &Weights::builtin(), i).unwrap();
        let out = render(&r, &Engine::builtin(), "x.json");
        assert!(
            out.contains("Автозагрузка: проверено не полностью"),
            "{out}"
        );
        assert!(out.contains("Установленные программы: список получен не полностью"));
    }

    #[test]
    fn list_only_components_are_never_shown_as_checked() {
        let r = build(vec![], all());
        for c in LIST_ONLY {
            let t = status_text(&r, c);
            assert!(t.contains("анализ пока не выполняется"), "{c:?}: {t}");
            assert_ne!(t, "проверено");
        }
        assert_eq!(status_text(&r, Component::Defender), "проверено");
        let out = render(&r, &Engine::builtin(), "x.json");
        assert!(!out.contains("Запущенные процессы: проверено\n"));
        assert!(out.contains("Установленные программы: список получен"));
        let r = build(vec![], vec![Component::Defender]);
        assert_eq!(status_text(&r, Component::Process), "не проверено");
    }

    #[test]
    fn hint_is_todo_of_every_rule_and_generic_for_service_codes() {
        let e = Engine::builtin();
        // id правил — из v0.json (без serde_json: у CLI его нет); сам `todo` сверяет с ru.json тест движка.
        let rules = include_str!("../../../packages/rules-engine/rules/v0.json");
        let ids: Vec<&str> = rules
            .split("\"id\": \"")
            .skip(1)
            .map(|t| t.split('"').next().unwrap())
            .collect();
        assert!(ids.len() > 10);
        for id in ids {
            let todo = e.todo(id).expect(id);
            assert!(!todo.is_empty() && todo.chars().count() <= MAX_HINT);
            assert_eq!(hint(&e, id), todo, "{id}");
        }
        for id in [RULE_NOT_CHECKED, RULE_INCOMPLETE] {
            let h = hint(&e, id);
            assert!(h.contains("запустите проверку Guardian ещё раз"), "{id}");
        }
        for id in ["CHK-999", "XXX-999"] {
            let h = hint(&e, id);
            assert_eq!(
                h, "Состояние проверить не удалось, посмотрите его вручную.",
                "{id}"
            );
            assert!(
                !h.contains("повышения прав") && !h.contains("в порядке"),
                "{id}"
            );
        }
    }

    #[test]
    fn utc_and_uuid_are_well_formed() {
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc(1_782_000_000 + 86_400 * 60), utc(1_787_184_000));
        assert_eq!(utc(951_782_400), "2000-02-29T00:00:00Z");
        let u = uuid_v4();
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
        assert_ne!(u, uuid_v4());
        // Метка времени и идентификатор проходят схему отчёта.
        let r = build(vec![], all());
        assert_eq!(r.report_id().len(), 36);
        assert!(r.generated_at().ends_with('Z'));
        assert_eq!(utc(1_782_000_000).len(), 20);
    }

    #[test]
    fn safe_strips_controls_and_truncates() {
        assert_eq!(safe("a\u{1b}[31mb\n\u{202e}c"), "a?[31mb??c");
        assert_eq!(safe(&"я".repeat(200)).chars().count(), MAX_TEXT + 1);
    }

    #[test]
    fn unchecked_is_not_ok_and_partial() {
        let r = build(vec![], vec![Component::Defender]);
        assert!(is_partial(&r));
        let text = render(&r, &Engine::builtin(), "x.json");
        assert!(text.contains("Брандмауэр: не проверено"));
        assert!(!text.contains("проблем не найдено."));
        assert!(text.contains("Не проверено: Брандмауэр"));
        assert!(text.contains("x.json"));
    }

    #[test]
    fn fully_checked_clean_report_is_ok_and_not_partial() {
        let r = build(vec![], all());
        assert!(!is_partial(&r));
        assert!(
            render(&r, &Engine::builtin(), "x").contains("Среди проверенного проблем не найдено.")
        );
    }

    #[test]
    fn indicators_of_infection_never_read_as_all_clear() {
        let r = build(
            vec![ev(
                EventKind::ThreatDetected,
                Component::Defender,
                Severity::High,
                "Trojan:Win32/X",
            )],
            all(),
        );
        let text = render(&r, &Engine::builtin(), "x");
        // Итог берётся из отчёта (report.rs): с признаками заражения статус не «ok».
        assert_ne!(r.status(), ReportStatus::Ok);
        assert!(text.contains("найдены признаки"));
        assert!(!text.contains("Среди проверенного проблем не найдено."));
    }

    #[test]
    fn top_is_limited_and_untrusted_text_is_data() {
        let evs: Vec<_> = (0..8)
            .map(|i| {
                ev(
                    EventKind::AutostartAdded,
                    Component::Autostart,
                    Severity::Info,
                    &format!("{i}{}", "x".repeat(150)),
                )
            })
            .collect();
        let text = render(&build(evs, all()), &Engine::builtin(), "x");
        assert!(!text.contains(&"x".repeat(MAX_TEXT + 1)));
        assert!(
            text.lines()
                .filter(|l| l.starts_with(|c: char| c.is_ascii_digit()) && l.contains(". "))
                .count()
                <= TOP
        );
    }

    #[test]
    fn service_dir_is_refused() {
        let svc = ReportStore::default_dir().to_string_lossy().to_uppercase() + "\\";
        assert!(out_dir(Some(svc)).is_err());
        assert!(out_dir(Some("C:\\tmp\\x".into())).is_ok());
    }

    #[test]
    fn elevated_token_is_refused_with_own_code() {
        assert!(elevation_gate(Some(false)).is_none());
        assert_eq!(elevation_gate(Some(true)).unwrap().0, EXIT_ELEVATED);
        assert_eq!(elevation_gate(None).unwrap().0, EXIT_ERROR);
    }

    #[test]
    fn risk_and_infection_are_not_zero() {
        let infected = build(
            vec![ev(
                EventKind::ThreatDetected,
                Component::Defender,
                Severity::High,
                "T",
            )],
            all(),
        );
        assert_eq!(exit_code(&infected), EXIT_RISK);
        assert!(render(&infected, &Engine::builtin(), "x")
            .contains("ВНИМАНИЕ: найдены признаки заражения."));
        let risk = build(
            vec![ev(
                EventKind::ProtectionStateChanged,
                Component::Defender,
                Severity::High,
                "x",
            )],
            all(),
        );
        assert_eq!(risk.status(), ReportStatus::Risk);
        assert_eq!(exit_code(&risk), EXIT_RISK);
        assert_eq!(exit_code(&build(vec![], all())), EXIT_OK);
        assert_eq!(
            exit_code(&build(vec![], vec![Component::Defender])),
            EXIT_PARTIAL
        );
    }

    #[test]
    fn bad_args_give_usage_code() {
        assert_eq!(run(&["--nope".into()]), EXIT_USAGE);
        assert_eq!(run(&["--out".into()]), EXIT_USAGE);
    }
}
