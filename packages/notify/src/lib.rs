//! Уведомления десктопа (T-0035, T-0040, T-0157): что сменилось между отчётами службы и когда об этом сказать.
//! Решение принимает ядро приложения: отчёты и выключенные категории (T-0196) оно получает от службы само, окно
//! присылает только тихие часы, частоту и отметки. Без зависимости от tauri и системы — время и отчёт передаются снаружи.
//!
//! - Уведомление — по СМЕНЕ состояния, а не по каждому отчёту. «Неизвестно» (компонент не проверен) не меняет
//!   запомненное и никогда не читается как «снова включено». Неполная проверка любой категории защиты (T-0195, T-0197,
//!   T-0204, T-0205) доказывает только худшее: находка high/critical предупреждает, остальное не учитывается, «в порядке» не
//!   выставляется. Прямо прочитанное «включено» (`read_as_on`) лишь разрешает следующее предупреждение.
//! - Приоритет — по серьёзности находки: high/critical — предупреждение (приходит и в тихие часы), остальное —
//!   рекомендация (ждёт конца тихих часов и соблюдает выбранную частоту).
//! - Выключенная категория молчит вся, в том числе о выключенной защите (решение владельца, T-0196). Что выключено,
//!   хранит служба; в файле этого крейта настройки нет, прежние переключатели из него не читаются.
//! - Всё готовое к показу объединяется в одно уведомление. Неотправленное ждёт, пока состояние не восстановилось.
//! - В текстах только фиксированные строки: имена файлов, пути и программы из отчёта (недоверенные и личные) туда не
//!   попадают.
//!
//! data-inventory: DI-023

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

pub const CATEGORIES: [&str; 8] = [
    "defender",
    "firewall",
    "smartscreen",
    "windows_update",
    "autostart",
    "programs",
    // T-0157: своей настройки не имеет — выключается, только если выключены и автозагрузка, и программы.
    "baseline_reset",
    // T-0110: своей настройки не имеет — это про Defender, выключается вместе с ним.
    "third_party_av",
];

/// Не чаще одного уведомления на категорию за это время (секунды).
pub const MIN_GAP: u64 = 600;
const MAX_SEEN: usize = 500;
const MAX_MARKS: usize = 200;
const DAY: u64 = 86_400;

/// Находки, означающие «выключено».
const OFF_RULES: [(&str, &[&str]); 4] = [
    ("defender", &["DEF-001"]),
    ("firewall", &["FW-001", "FW-002"]),
    ("smartscreen", &["SS-001", "SS-002", "SS-003"]),
    ("windows_update", &["WU-001", "WU-007", "WU-010", "WU-011"]),
];

/// Категории защиты, у которых есть состояние «выключено». Открыто ради теста: он требует проверить каждую.
pub fn protection() -> impl Iterator<Item = &'static str> {
    OFF_RULES.into_iter().map(|(category, _)| category)
}

/// Защита категории прямо прочитана как включённая, хотя проверка неполная. Это не «в порядке». Сейчас такое значение
/// есть в отчёте только у Defender: служба пишет `on` лишь по активному Defender с прочитанной защитой.
fn read_as_on(report: &Value, category: &str) -> bool {
    category == "defender" && report["defender_summary"]["realtime"].as_str() == Some("on")
}

/// Переключатели, которые до T-0196 хранились в профиле. Теперь их хранит служба.
const MOVED: [&str; 6] = [
    "defender",
    "firewall",
    "smartscreen",
    "windows_update",
    "autostart",
    "programs",
];

/// Настройки из файла: прежние переключатели категорий отбрасываются, остальное — по обычным правилам.
fn stored_prefs<'de, D: Deserializer<'de>>(d: D) -> Result<Prefs, D::Error> {
    let mut v = Value::deserialize(d)?;
    if let Some(m) = v.as_object_mut() {
        m.retain(|k, _| !MOVED.contains(&k.as_str()));
    }
    serde_json::from_value(v).map_err(serde::de::Error::custom)
}

/// Говорить ли о категории, если служба назвала выключенными `off`.
fn enabled(off: &BTreeSet<String>, category: &str) -> bool {
    let on = |c: &str| !off.contains(c);
    match category {
        "third_party_av" => on("defender"),
        "baseline_reset" => on("autostart") || on("programs"),
        c => CATEGORIES.contains(&c) && on(c),
    }
}

/// Настройки окна. `normal` — ключи отметок «это нормально» (`apps/desktop/src/normal.ts`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Prefs {
    pub quiet: bool,
    /// Тихие часы по местному времени, часы 0–23; конец меньше начала — через полночь.
    pub quiet_from: u8,
    pub quiet_to: u8,
    /// Как часто напоминать рекомендациями одной категории, минуты.
    pub gap_minutes: u32,
    pub normal: Vec<String>,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            quiet: false,
            quiet_from: 22,
            quiet_to: 8,
            gap_minutes: 10,
            normal: Vec::new(),
        }
    }
}

impl Prefs {
    fn quiet_at(&self, minute: Option<u16>) -> bool {
        let Some(m) = minute else { return false };
        let (from, to) = (
            u16::from(self.quiet_from) * 60,
            u16::from(self.quiet_to) * 60,
        );
        self.quiet
            && if from <= to {
                (from..to).contains(&m)
            } else {
                m >= from || m < to
            }
    }
}

#[derive(Debug, PartialEq)]
pub struct Toast {
    pub title: &'static str,
    pub body: String,
    pub warning: bool,
    pub notices: Vec<&'static str>,
}

/// Всё, что переживает перезапуск приложения. Хранится на этом компьютере в профиле пользователя.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    #[serde(deserialize_with = "stored_prefs")]
    prefs: Prefs,
    /// Категории, выключенные по словам службы (T-0196). В файл не пишется и из него не читается.
    #[serde(skip)]
    off: BTreeSet<String>,
    /// Был ли хоть один отчёт: первый — точка отсчёта для защиты.
    started: bool,
    known: BTreeMap<String, String>,
    /// event_id записей автозагрузки и программ, уже учтённых.
    seen: Vec<String>,
    /// Ждут показа: категория → это предупреждение.
    pending: BTreeMap<String, bool>,
    /// Новые записи автозагрузки, о которых ещё не сказано: ключи их находок (для отметок «это нормально»).
    entries: Vec<Vec<String>>,
    /// То же для новых программ.
    programs: Vec<Vec<String>>,
    /// Ключи находок «обновления остановлены» из последней учтённой проверки: полной или неполной с находкой high
    /// (WU-010/011 можно отметить «это нормально»).
    updates: Vec<String>,
    /// То же для находок «SmartScreen выключен» (отметить можно только SS-003).
    smartscreen: Vec<String>,
    /// В последнем отчёте был сброс базы: пока он повторяется, это тот же сброс.
    reset: bool,
    /// Когда категорию показывали в последний раз (unix, секунды).
    last: BTreeMap<String, u64>,
    /// Показано уведомлений по дням (номер дня от 1970-01-01, UTC) — локальная метрика.
    shown: BTreeMap<u64, u32>,
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key].as_array().map_or(&[], Vec::as_slice)
}
fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}

/// Ключ, который мог вернуть `normalKey` окна, — те же отказы, что у `parseKey` в `normal.ts`: localStorage не даёт
/// заглушить важное. Перечень компонентов, правила и серьёзности менять вместе с `COMPONENTS`, `MARKABLE` и
/// `unmarkableRule` там же.
fn markable(key: &str) -> bool {
    let Ok(parts) = serde_json::from_str::<[String; 6]>(key) else {
        return false;
    };
    let [component, rule, severity, ..] = &parts;
    [
        "defender",
        "firewall",
        "smartscreen",
        "windows_update",
        "autostart",
        "program",
        "process",
        "network",
    ]
    .contains(&component.as_str())
        && !rule.starts_with("CHK-")
        && !rule.starts_with("FW-")
        && (!rule.starts_with("SS-") || rule == "SS-003")
        && ["info", "low", "medium"].contains(&severity.as_str())
}

/// Ключ отметки «это нормально» — та же строка, что `normalKey` в окне (JSON из шести строк).
fn mark_key(finding: &Value, event: &Value) -> String {
    let component = finding["component"]
        .as_str()
        .unwrap_or_else(|| str_of(event, "component"));
    let path = str_of(&event["subject"], "path").to_lowercase();
    // Как в normalKey: event_id различает только записи автозагрузки и программы.
    let once = match str_of(event, "kind") {
        "autostart_added" | "program_installed" => str_of(event, "event_id"),
        _ => "",
    };
    serde_json::json!([
        component,
        str_of(finding, "rule_id"),
        str_of(finding, "severity"),
        str_of(&event["subject"], "name"),
        path,
        once,
    ])
    .to_string()
}

impl State {
    /// Текущие настройки (для файла экспорта на экране «Приватность», T-0044).
    pub fn prefs(&self) -> &Prefs {
        &self.prefs
    }

    pub fn set_prefs(&mut self, mut prefs: Prefs) {
        prefs.quiet_from = prefs.quiet_from.min(23);
        prefs.quiet_to = prefs.quiet_to.min(23);
        prefs.gap_minutes = prefs.gap_minutes.clamp(10, 24 * 60);
        prefs.normal.retain(|k| markable(k));
        prefs.normal.truncate(MAX_MARKS);
        self.prefs = prefs;
        self.prune();
    }

    /// Какие категории выключены — по ответу службы.
    pub fn set_off<S: Into<String>>(&mut self, off: impl IntoIterator<Item = S>) {
        self.off = off.into_iter().map(Into::into).collect();
        self.prune();
    }

    /// Убрать ожидающее, о чём говорить больше не надо: выключенные категории и отмеченные «это нормально».
    fn prune(&mut self) {
        let (prefs, off) = (&self.prefs, &self.off);
        self.pending.retain(|c, _| enabled(off, c));
        let unmarked =
            |keys: &Vec<String>| keys.is_empty() || !keys.iter().all(|k| prefs.normal.contains(k));
        self.entries
            .retain(|k| enabled(off, "autostart") && unmarked(k));
        self.programs
            .retain(|k| enabled(off, "programs") && unmarked(k));
        // Всё отмечено — для уведомлений это «в порядке»: следующее неотмеченное снова будет новостью.
        for (category, keys) in [
            ("windows_update", &self.updates),
            ("smartscreen", &self.smartscreen),
        ] {
            if !unmarked(keys) {
                self.pending.remove(category);
                self.known.insert(category.into(), "ok".into());
            }
        }
    }

    /// Учесть отчёт службы (уже проверенный по схеме).
    pub fn observe(&mut self, report: &Value) {
        let findings = list(report, "findings");
        let checked = list(report, "checked_components");
        let has = |rule: &str| findings.iter().any(|f| str_of(f, "rule_id") == rule);
        for (category, rules) in OFF_RULES {
            let off = rules.iter().any(|r| has(r));
            let warning = findings.iter().any(|f| {
                rules.contains(&str_of(f, "rule_id"))
                    && matches!(str_of(f, "severity"), "high" | "critical")
            });
            // T-0205: одно правило для всех категорий — неполная проверка доказывает только худшее (найденное high),
            // остальное — «неизвестно». Ожидающее предупреждение она не снимает.
            // SmartScreen «проверен» не бывает (личные настройки не читаются): хватает того, что HKLM прочитан целиком —
            // других причин неполноты нет.
            let mut gaps = list(report, "incomplete_reasons")
                .iter()
                .filter(|g| str_of(g, "component") == category)
                .map(|g| str_of(g, "reason"))
                .peekable();
            let machine_read = category == "smartscreen"
                && gaps.peek().is_some()
                && gaps.all(|reason| reason == "user_profile_unread");
            if !warning && !machine_read && !checked.iter().any(|c| c.as_str() == Some(category)) {
                // После «выключено» прочитанное «включено» — не «в порядке», но новое выключение снова новость.
                if !off
                    && read_as_on(report, category)
                    && self.known.get(category).is_some_and(|k| k == "off")
                {
                    self.known.insert(category.into(), "read_on".into());
                }
                continue;
            }
            let before = self.known.get(category).map(String::as_str);
            // T-0187, T-0195: после рекомендации возможно предупреждение. «off_low» — предупреждения ещё не было;
            // «off» держится до восстановления, чтобы не предупреждать повторно.
            let low =
                !warning && (before != Some("off") || self.pending.get(category) == Some(&true));
            let now = if off && low {
                "off_low"
            } else if off {
                "off"
            } else if category == "defender" && has("DEF-007") {
                "partial"
            } else {
                "ok"
            };
            let changed = self.started && before != Some(now);
            // T-0154: и после «выключено» тоже — частичное подтверждение можно подделать.
            let partial = changed && now == "partial";
            if off {
                if changed || self.pending.contains_key(category) {
                    self.pending.insert(category.into(), warning);
                }
            } else {
                self.pending.remove(category);
            }
            if matches!(category, "windows_update" | "smartscreen") {
                let events = list(report, "events");
                let keys = findings
                    .iter()
                    .filter(|f| rules.contains(&str_of(f, "rule_id")))
                    .map(|f| {
                        let id = str_of(f, "event_id");
                        let event = events.iter().find(|e| str_of(e, "event_id") == id);
                        mark_key(f, event.unwrap_or(&Value::Null))
                    })
                    .collect();
                if category == "smartscreen" {
                    self.smartscreen = keys;
                } else {
                    self.updates = keys;
                }
            }
            if category == "defender" {
                if partial {
                    self.pending.insert("third_party_av".into(), false);
                } else if now != "partial" {
                    self.pending.remove("third_party_av");
                }
            }
            self.known.insert(category.into(), now.into());
        }
        for event in list(report, "events") {
            let id = str_of(event, "event_id");
            let queue = match str_of(event, "kind") {
                "autostart_added" => &mut self.entries,
                "program_installed" => &mut self.programs,
                _ => continue,
            };
            if self.seen.iter().any(|s| s == id) {
                continue;
            }
            self.seen.push(id.to_owned());
            let keys = findings
                .iter()
                .filter(|f| str_of(f, "event_id") == id)
                .map(|f| mark_key(f, event))
                .collect();
            queue.push(keys);
        }
        let extra = self.seen.len().saturating_sub(MAX_SEEN);
        self.seen.drain(..extra);
        let extra = self.entries.len().saturating_sub(MAX_SEEN);
        self.entries.drain(..extra);
        let extra = self.programs.len().saturating_sub(MAX_SEEN);
        self.programs.drain(..extra);
        let reset = list(report, "incomplete_reasons")
            .iter()
            .any(|g| str_of(g, "reason") == "baseline_reset");
        if reset && !self.reset {
            self.pending.insert("baseline_reset".into(), false);
        }
        self.reset = reset;
        self.started = true;
        self.prune();
    }

    fn ready(&self, category: &str, warning: bool, now: u64) -> bool {
        let gap = if warning {
            MIN_GAP
        } else {
            u64::from(self.prefs.gap_minutes) * 60
        };
        // Часы перевели назад дальше окна — прежняя отметка ничего не говорит.
        self.last
            .get(category)
            .is_none_or(|&t| t > now + gap || now >= t + gap)
    }

    /// Что показать сейчас (`minute` — минута местных суток, если известна). Состояние не меняется: пока не вызван
    /// [`State::shown`], то же самое останется ждать.
    pub fn due(&self, now: u64, minute: Option<u16>) -> Option<Toast> {
        let quiet = self.prefs.quiet_at(minute);
        let waiting = |c: &str| match c {
            "autostart" => (!self.entries.is_empty()).then_some(false),
            "programs" => (!self.programs.is_empty()).then_some(false),
            _ => self.pending.get(c).copied(),
        };
        let due: Vec<(&'static str, bool)> = CATEGORIES
            .into_iter()
            .filter_map(|c| waiting(c).map(|w| (c, w)))
            .filter(|&(c, w)| (w || !quiet) && self.ready(c, w, now))
            .collect();
        let warning = due.iter().any(|d| d.1);
        let notices: Vec<_> = due.iter().map(|d| d.0).collect();
        let (title, body) = match notices[..] {
            [] => return None,
            [one] => {
                let (title, body) = text(one, warning)?;
                (title, body.to_owned())
            }
            _ => (
                title(warning),
                format!(
                    "Несколько изменений: {}. Это повод посмотреть, а не доказательство проблемы. Откройте Guardian.",
                    notices.iter().map(|c| short(c)).collect::<Vec<_>>().join(", ")
                ),
            ),
        };
        Some(Toast {
            title,
            body,
            warning,
            notices,
        })
    }

    /// Система показала уведомление.
    pub fn shown(&mut self, toast: &Toast, now: u64) {
        for &c in &toast.notices {
            self.pending.remove(c);
            match c {
                "autostart" => self.entries.clear(),
                "programs" => self.programs.clear(),
                _ => {}
            }
            self.last.insert(c.into(), now);
        }
        let today = now / DAY;
        *self.shown.entry(today).or_default() += 1;
        self.shown.retain(|&d, _| d + 30 > today);
    }

    /// Сколько уведомлений показано за последние 30 дней.
    pub fn shown_30d(&self, now: u64) -> u32 {
        let today = now / DAY;
        self.shown
            .iter()
            .filter(|(&d, _)| d + 30 > today)
            .map(|(_, n)| n)
            .sum()
    }

    /// Нет файла или он повреждён — с чистого листа.
    pub fn load(path: &Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec(self)?)?;
        std::fs::rename(tmp, path)
    }
}

fn title(warning: bool) -> &'static str {
    if warning {
        "Guardian: предупреждение"
    } else {
        "Guardian: есть что посмотреть"
    }
}

/// Название категории в сгруппированном уведомлении; открыто ради теста УГ-17.
pub fn short(category: &str) -> &'static str {
    match category {
        "defender" => "защита Defender",
        "firewall" => "брандмауэр",
        "smartscreen" => "SmartScreen",
        "windows_update" => "обновления Windows",
        "autostart" => "новые записи в автозагрузке",
        "programs" => "новые программы",
        "baseline_reset" => "список изменений начат заново",
        _ => "сменился антивирус",
    }
}

macro_rules! body {
    ($what:literal) => {
        concat!(
            $what,
            " Это повод посмотреть, а не доказательство проблемы. Откройте Guardian."
        )
    };
}

/// Заголовок и текст по коду категории; неизвестный код — `None`.
pub fn text(category: &str, warning: bool) -> Option<(&'static str, &'static str)> {
    let body = match category {
        "defender" => body!("Похоже, защита Defender выключена."),
        "firewall" => body!("Похоже, брандмауэр выключен или ослаблен."),
        "smartscreen" => body!("Похоже, SmartScreen выключен."),
        "windows_update" => body!("Похоже, автоматические обновления Windows выключены или не работают."),
        "autostart" => body!("В автозагрузке появилась новая запись."),
        "programs" => body!("В списке установленных программ появилось новое."),
        "baseline_reset" => body!("Список изменений начат заново: прежние изменения неизвестны."),
        // Текст утверждён владельцем (T-0110) — дословно, без общей приписки.
        "third_party_av" => "Защиту теперь обеспечивает другой антивирус. Если вы его не устанавливали, откройте Guardian.",
        _ => return None,
    };
    Some((title(warning), body))
}
