//! Риск-движок v2 (T-0027, корреляция — T-0038): оценка инцидента и категория поверх отчёта `ScanReport`.
//!
//! **Связь с Score v0 (одна шкала, не две).** Баллы риска — те же `severity_points` из `score-v0.json`
//! (`Weights::points`): info 0, low 3, medium 10, high 25, critical 40. Score v0 отвечает «сколько защиты потеряно в
//! целом» (100 минус сумма баллов всех находок); риск инцидента — «насколько серьёзна одна группа связанных признаков».
//! Порог `critical_from` равен 100 − `risk_below` (тест `scales_are_reconciled`): инцидент, набравший столько же,
//! сколько нужно для статуса «риск» по Score, — критический. Расхождения намеренные и только эти:
//! 1. Score не считает баллы за `threat_detected` и `unusual_connection` (это не «состояние защиты»), а риск инцидента
//!    считает по серьёзности находки — это как раз признаки, на которые нужно обратить внимание.
//! 2. Score суммирует всё по компьютеру (много слабых мест растут в сумме); общая категория риска — худший инцидент.
//!
//! **Инцидент** — все признаки одного объекта (обезличенный путь `subject.path`, нормализованный), в том числе из
//! разных компонентов (новая запись автозапуска + соединение той же программы). Признаки без пути — по компоненту
//! (`Component`; без компонента — отдельная группа). Путь — только ключ равенства: на баллы ни он, ни имя не влияют.
//! Разные объекты не складываются: три несвязанные программы — три инцидента, а не один «серьёзный».
//! ponytail: связь только по точному пути; у программ из реестра пути нет — сопоставление по каталогу/издателю, если
//! понадобится, отдельно.
//!
//! **Расчёт** (целые числа, без времени и случайности; порядок событий не важен):
//! `риск = Σ баллов различных правил + min(повторов, repeat_cap) × repeat_points + контекст`. Повторы одного правила
//! (например, 500 записей автозапуска без пути) добавляют не больше `repeat_cap × repeat_points`, а сами различные
//! правила не обрезаются: серьёзный признак не теряется за потоком безобидных. Повторы без баллов (info) не добавляют ничего.
//! **Категория** = большее из «порог по баллам» и «пол по худшей серьёзности»: инцидент не ниже худшей из находок
//! (high-находка — не меньше High). Добавление событий риск и категорию не снижает.
//!
//! **Контекст** (репутация, критичность данных) — входы со значением «неизвестно» по умолчанию; источников для них
//! пока нет. Значения только повышающие: «хорошей репутации» нет, издатель и подпись доверием не считаются.
//!
//! **«Неизвестно» не равно «хорошо».** `check_failed`, непроверенный обязательный компонент и неполный результат —
//! находки (CHK-*) со своими баллами. Общая категория не ниже Medium, если не проверен обязательный компонент;
//! неполный необязательный (например, сеть под службой) категорию не поднимает, но `complete = false`, и текст
//! говорит «не всё удалось проверить».
//!
//! **Категория определяет только действие-уведомление** ([`Notice`]): запись, рекомендация, предупреждение.
//! Исправлений и блокировок нет (их выбор — отдельный закрытый перечень `ActionId` и согласие пользователя).
//! Каждый признак — повод обратить внимание, а не доказательство заражения.
//!
//! Веса и пороги — `rules/risk-v1.json`, встроены в сборку; файла пользователя и переменных окружения нет.

use crate::report::Weights;
use guardian_shared_types::path::object_key;
use guardian_shared_types::{
    is_open_threat, Component, EventKind, InfectionAssessment, ReportFinding, ScanReport,
    SecurityEvent, Severity,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

const BUILTIN: &str = include_str!("../rules/risk-v1.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    Low,
    Medium,
    High,
    Critical,
}

/// Что делаем по категории. Только уведомление; ничего в системе не меняется.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    /// Только запись в журнал, без уведомления.
    Record,
    /// Показать рекомендацию.
    Recommend,
    /// Показать предупреждение.
    Warn,
}

impl Category {
    pub fn notice(self) -> Notice {
        match self {
            Category::Low => Notice::Record,
            Category::Medium => Notice::Recommend,
            Category::High | Category::Critical => Notice::Warn,
        }
    }

    /// Честная формулировка: признак — повод обратить внимание, а не доказательство заражения.
    pub fn text_ru(self) -> &'static str {
        match self {
            Category::Low => "Есть незначительные признаки, подробности в отчёте.",
            Category::Medium => "Есть признаки, на которые стоит обратить внимание. Это не значит, что компьютер заражён — проверьте рекомендацию.",
            Category::High => "Есть серьёзные признаки, на которые нужно обратить внимание. Это не доказательство заражения, но игнорировать их не стоит.",
            Category::Critical => "Есть самые серьёзные признаки, на которые стоит обратить внимание как можно скорее. Это не доказательство заражения, но откладывать не стоит.",
        }
    }

    fn floor_of(s: Severity) -> Category {
        match s {
            Severity::Info | Severity::Low => Category::Low,
            Severity::Medium => Category::Medium,
            Severity::High => Category::High,
            Severity::Critical => Category::Critical,
        }
    }
}

/// Репутация объекта. Источников нет, поэтому живёт только `Unknown`; значения только повышающие.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Reputation {
    #[default]
    Unknown,
    Poor,
}

/// Критичность данных объекта. Источников нет; `Unknown` риск не снижает.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DataCriticality {
    #[default]
    Unknown,
    Elevated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Context {
    pub reputation: Reputation,
    pub data: DataCriticality,
}

/// Один признак: правило, серьёзность и компонент. Текст из событий сюда не попадает.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    pub component: Option<Component>,
    pub rule_id: String,
    pub severity: Severity,
    /// Ключ пути объекта ([`object_key`]) — только ключ корреляции, на баллы не влияет.
    pub object: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incident {
    /// Компонент группы; у инцидента объекта из нескольких компонентов — первый из них по порядку перечня.
    pub component: Option<Component>,
    /// Объект, по которому связаны признаки; `None` — группа компонента.
    pub object: Option<String>,
    pub risk: u32,
    pub category: Category,
    /// Различные правила инцидента, по возрастанию.
    pub rule_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    /// По убыванию риска, при равенстве — по компоненту и объекту.
    pub incidents: Vec<Incident>,
    pub overall: Category,
    /// Проверено целиком: отчёт не урезан (`truncated`), нет неполных компонентов и событий `check_failed` (у любого
    /// компонента) и проверены все обязательные. Необязательный компонент, которого в отчёте нет вовсе, не считается.
    pub complete: bool,
    /// Defender сообщил об угрозе (событие `threat_detected` или `infection_assessment = IndicatorsFound`).
    pub threat_reported: bool,
    /// Признаки есть, и все они — неполнота проверки, угрозы нет (для [`Assessment::text_ru`]).
    only_incompleteness: bool,
    /// Обязательный компонент не проверен из-за сбоя (не из-за ограничения версии) — нужен совет о повторном сбое.
    required_failed: bool,
}

impl Assessment {
    pub fn notice(&self) -> Notice {
        self.overall.notice()
    }

    /// Общий текст с учётом `complete` и сообщения Defender об угрозе: «всё в порядке» не выводится никогда; без признаков, но с неполной проверкой —
    /// честно «не всё удалось проверить». Если все признаки — только неполнота проверки (любая категория), говорим, что проверено не всё, а не
    /// про «признаки, на которые стоит обратить внимание». При сбое проверки обязательного компонента (УГ-11) добавляется
    /// совет на случай повторения. Выводящая оценку задача показывает этот текст без изменений.
    pub fn text_ru(&self) -> String {
        let text = self.summary_ru();
        if self.required_failed {
            format!("{text} Если сбой повторится, запустите полную проверку Microsoft Defender или установленного антивируса.")
        } else {
            text
        }
    }

    fn summary_ru(&self) -> String {
        if !self.complete && self.only_incompleteness {
            return "Проверено не всё, поэтому оценка неполная: по непроверенному нельзя сказать, защищён ли компьютер. В проверенном других признаков не найдено — что не удалось проверить, указано в отчёте.".to_owned();
        }
        let base = if self.threat_reported {
            "Defender сообщил об угрозе. Откройте журнал Defender и проверьте, что с ней сделано."
        } else if self.incidents.is_empty() {
            "Заметных признаков не найдено."
        } else {
            self.overall.text_ru()
        };
        if self.complete {
            base.to_owned()
        } else {
            format!("{base} Не всё удалось проверить.")
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskConfig {
    #[serde(rename = "_note")]
    _note: String,
    pub version: String,
    medium_from: u32,
    high_from: u32,
    critical_from: u32,
    repeat_points: u32,
    repeat_cap: u32,
    reputation_poor_points: u32,
    data_elevated_points: u32,
}

impl RiskConfig {
    pub fn builtin() -> Self {
        Self::from_json(BUILTIN).expect("встроенные пороги валидны (проверяет тест)")
    }

    /// Только для встроенной строки и тестов: из пользовательского файла или окружения конфигурация не читается.
    pub(crate) fn from_json(json: &str) -> Result<Self, String> {
        let c: RiskConfig = serde_json::from_str(json).map_err(|_| "риск: неверный формат")?;
        if !(0 < c.medium_from && c.medium_from < c.high_from && c.high_from < c.critical_from)
            || c.critical_from > 100
        {
            return Err("риск: пороги должны строго расти в пределах 1..=100".into());
        }
        if c.repeat_points > 10
            || c.repeat_cap > 20
            || c.reputation_poor_points > 50
            || c.data_elevated_points > 50
        {
            return Err("риск: значение вне допустимого диапазона".into());
        }
        Ok(c)
    }

    fn category_of(&self, risk: u32) -> Category {
        if risk >= self.critical_from {
            Category::Critical
        } else if risk >= self.high_from {
            Category::High
        } else if risk >= self.medium_from {
            Category::Medium
        } else {
            Category::Low
        }
    }
}

/// Порядок групп не зависит от порядка входа: ключ — индекс компонента.
fn key(c: Option<Component>) -> u8 {
    match c {
        Some(Component::Defender) => 0,
        Some(Component::Firewall) => 1,
        Some(Component::Smartscreen) => 2,
        Some(Component::WindowsUpdate) => 3,
        Some(Component::Autostart) => 4,
        Some(Component::Program) => 5,
        Some(Component::Process) => 6,
        Some(Component::Network) => 7,
        None => 8,
    }
}

#[derive(Default)]
struct Acc {
    component: Option<Component>,
    /// Ключи всех компонентов группы — чей контекст к ней относится.
    components: BTreeSet<u8>,
    /// rule_id -> (число, худшая серьёзность)
    rules: BTreeMap<String, (u64, Option<Severity>)>,
}

fn sev_rank(s: Severity) -> u8 {
    match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

/// Оценка по готовым признакам. Сумма — в `u64`, итог — с насыщением; повторы ограничены только в своей добавке.
pub fn assess_signals(
    signals: &[Signal],
    contexts: &[(Option<Component>, Context)],
    weights: &Weights,
    cfg: &RiskConfig,
) -> Vec<Incident> {
    // Ключ — (объект, компонент): у группы объекта компонент в ключ не входит.
    let mut groups: BTreeMap<(Option<&str>, u8), Acc> = BTreeMap::new();
    for s in signals {
        let object = s.object.as_deref();
        let group = (object, object.map_or(key(s.component), |_| 0));
        let acc = groups.entry(group).or_default();
        if acc.components.iter().all(|c| key(s.component) < *c) {
            acc.component = s.component;
        }
        acc.components.insert(key(s.component));
        let r = acc.rules.entry(s.rule_id.clone()).or_default();
        r.0 += 1;
        if r.1.is_none_or(|old| sev_rank(s.severity) > sev_rank(old)) {
            r.1 = Some(s.severity);
        }
    }
    let mut out: Vec<Incident> = groups
        .into_iter()
        .map(|((object, _), acc)| {
            let mut risk: u64 = 0;
            let mut worst = Severity::Info;
            for (count, sev) in acc.rules.values() {
                let sev = sev.unwrap_or(Severity::Info);
                let p = u64::from(weights.points(sev));
                risk += p;
                if p > 0 {
                    risk +=
                        (count - 1).min(u64::from(cfg.repeat_cap)) * u64::from(cfg.repeat_points);
                }
                if sev_rank(sev) > sev_rank(worst) {
                    worst = sev;
                }
            }
            // Несколько записей контекста одного компонента — берём сильнейшее: порядок записей не важен.
            let (poor, elevated) = contexts
                .iter()
                .filter(|(c, _)| acc.components.contains(&key(*c)))
                .fold((false, false), |(p, e), (_, ctx)| {
                    (
                        p || ctx.reputation == Reputation::Poor,
                        e || ctx.data == DataCriticality::Elevated,
                    )
                });
            if poor {
                risk += u64::from(cfg.reputation_poor_points);
            }
            if elevated {
                risk += u64::from(cfg.data_elevated_points);
            }
            let risk = u32::try_from(risk).unwrap_or(u32::MAX);
            Incident {
                component: acc.component,
                object: object.map(str::to_owned),
                risk,
                category: cfg.category_of(risk).max(Category::floor_of(worst)),
                rule_ids: acc.rules.into_keys().collect(),
            }
        })
        .collect();
    // Стабильно: при равных риске и компоненте порядок по объекту уже задан `BTreeMap`.
    out.sort_by_key(|i| (std::cmp::Reverse(i.risk), key(i.component)));
    out
}

/// Оценка отчёта: признаки — находки отчёта плюс события `threat_detected`, у которых находки нет (по серьёзности события).
pub fn assess(
    report: &ScanReport,
    contexts: &[(Option<Component>, Context)],
    weights: &Weights,
    cfg: &RiskConfig,
) -> Assessment {
    let object = |e: &SecurityEvent| e.subject().and_then(|s| s.path()).map(object_key);
    // Устранённая угроза — не признак (T-0199).
    let resolved = |f: &&ReportFinding| {
        report.events().iter().any(|e| {
            f.event_id() == Some(e.event_id())
                && e.kind() == EventKind::ThreatDetected
                && !is_open_threat(e)
        })
    };
    let mut signals: Vec<Signal> = report
        .findings()
        .iter()
        .filter(|f| !resolved(f))
        .map(|f| Signal {
            component: f.component(),
            rule_id: f.rule_id().to_owned(),
            severity: f.severity(),
            object: report
                .events()
                .iter()
                .find(|e| f.event_id() == Some(e.event_id()))
                .and_then(object),
        })
        .collect();
    for e in report.events() {
        let covered = report
            .findings()
            .iter()
            .any(|f| f.event_id() == Some(e.event_id()));
        if is_open_threat(e) && !covered {
            signals.push(Signal {
                component: Some(e.component()),
                rule_id: "THREAT".into(),
                severity: e.severity(),
                object: object(e),
            });
        }
    }
    let threat_event = report.events().iter().any(is_open_threat);
    let threat_reported =
        threat_event || report.infection_assessment() == InfectionAssessment::IndicatorsFound;
    // Урезание могло выбросить событие угрозы вместе с признаком: `infection_assessment` считается по всем событиям.
    // Тот же `rule_id`, что у признака события, — угроза в любом случае учитывается один раз (без двойного счёта).
    if threat_reported && !threat_event {
        signals.push(Signal {
            component: Some(Component::Defender),
            rule_id: "THREAT".into(),
            severity: Severity::Critical,
            object: None,
        });
    }
    let incidents = assess_signals(&signals, contexts, weights, cfg);
    // Только неполнота (T-0098, T-0105): каждый признак — служебная находка `CHK-100`/`CHK-101` или находка по событию
    // `check_failed`. Определяется по признакам, а не по тексту; признак `THREAT` появляется только вместе с угрозой.
    let only_incompleteness = !threat_reported
        && !signals.is_empty()
        && report.findings().iter().filter(|f| !resolved(f)).all(|f| {
            f.rule_id() == crate::report::RULE_NOT_CHECKED
                || f.rule_id() == crate::report::RULE_INCOMPLETE
                || report.events().iter().any(|e| {
                    e.kind() == EventKind::CheckFailed && f.event_id() == Some(e.event_id())
                })
        });
    // Проверено целиком: отчёт не урезан, нет неполных компонентов и сбоев проверки (у любого компонента, в том числе
    // необязательного) и проверены все обязательные. Необязательный компонент, которого в отчёте нет совсем, не
    // считается: списка ожидаемых компонентов у движка нет.
    let complete = report.truncated() != Some(true)
        && report.incomplete_components().is_empty()
        && !report
            .events()
            .iter()
            .any(|e| e.kind() == EventKind::CheckFailed)
        && weights
            .required_components
            .iter()
            .all(|c| report.checked_components().contains(c));
    // Пол Medium — только для непроверенного обязательного компонента. Неполный необязательный (например, сеть под
    // службой, где пути программ пользователя недоступны) категорию не поднимает, но `complete` остаётся false.
    let required_unchecked = weights
        .required_components
        .iter()
        .any(|c| !report.checked_components().contains(c));
    // T-0144: сбой события или обязательный компонент без отметки; только неполнота (`CHK-101`) — не сбой.
    let required_failed = weights.required_components.iter().any(|c| {
        report
            .events()
            .iter()
            .any(|e| e.kind() == EventKind::CheckFailed && e.component() == *c)
            || (!report.checked_components().contains(c)
                && !report.incomplete_components().contains(c))
    });
    let mut overall = incidents
        .iter()
        .map(|i| i.category)
        .max()
        .unwrap_or(Category::Low);
    if required_unchecked {
        overall = overall.max(Category::Medium);
    }
    // T-0094: сообщение Defender об угрозе — пол Medium по признаку `threat_reported`, а не по серьёзности находки или
    // события (иначе правило с серьёзностью info/low его обойдёт). Более высокая категория не понижается.
    if threat_reported {
        overall = overall.max(Category::Medium);
    }
    Assessment {
        incidents,
        overall,
        complete,
        threat_reported,
        only_incompleteness,
        required_failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(c: Component, rule: &str, sev: Severity) -> Signal {
        Signal {
            component: Some(c),
            rule_id: rule.into(),
            severity: sev,
            object: None,
        }
    }

    fn run(s: &[Signal]) -> Vec<Incident> {
        assess_signals(s, &[], &Weights::builtin(), &RiskConfig::builtin())
    }

    #[test]
    fn scales_are_reconciled() {
        // Одна шкала с Score v0: порог критического = баллы, с которых Score даёт статус «риск».
        let w = Weights::builtin();
        assert_eq!(RiskConfig::builtin().critical_from, 100 - w.risk_below);
    }

    #[test]
    fn config_is_strict() {
        let ok = BUILTIN;
        assert!(RiskConfig::from_json(ok).is_ok());
        for bad in [
            ok.replace("\"medium_from\": 10", "\"medium_from\": 30"),
            ok.replace("\"high_from\": 25", "\"high_from\": 10"),
            ok.replace("\"critical_from\": 50", "\"critical_from\": 101"),
            ok.replace("\"medium_from\": 10", "\"medium_from\": 0"),
            ok.replace("\"repeat_cap\": 5", "\"repeat_cap\": 21"),
            ok.replace("\"version\"", "\"extra\": 1, \"version\""),
            ok.replace(
                "\"data_elevated_points\": 10",
                "\"data_elevated_points\": -1",
            ),
            "{}".into(),
        ] {
            assert!(RiskConfig::from_json(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn config_cannot_come_from_user_or_env() {
        let src = include_str!("risk.rs");
        let code = src.split("#[cfg(test)]").next().unwrap();
        for banned in [
            "std::env",
            "std::fs",
            "std::net",
            "std::process",
            "std::time",
        ] {
            assert!(!code.contains(banned), "{banned}");
        }
    }

    #[test]
    fn many_repeats_do_not_overflow_or_hide_serious_signal() {
        let mut v: Vec<Signal> = (0..300_000)
            .map(|_| sig(Component::Defender, "DEF-006", Severity::Info))
            .collect();
        v.extend((0..300_000).map(|_| sig(Component::Defender, "DEF-003", Severity::Medium)));
        v.push(sig(Component::Defender, "DEF-001", Severity::High));
        let i = run(&v).remove(0);
        // 25 + 10 + 5 повторов (cap) = 40; info-повторы не добавляют.
        assert_eq!((i.risk, i.category), (40, Category::High));
        let low_only: Vec<_> = (0..300_000)
            .map(|_| sig(Component::Autostart, "AUT-001", Severity::Low))
            .collect();
        let i = run(&low_only).remove(0);
        assert_eq!((i.risk, i.category), (3 + 5, Category::Low));
    }

    #[test]
    fn extra_signals_never_lower_risk() {
        let base = vec![
            sig(Component::Firewall, "FW-001", Severity::High),
            sig(Component::Firewall, "FW-004", Severity::Low),
        ];
        let before = run(&base)[0].clone();
        for extra in [
            sig(Component::Firewall, "FW-003", Severity::Info),
            sig(Component::Firewall, "FW-004", Severity::Low),
            sig(Component::Firewall, "FW-004", Severity::Info),
            sig(Component::Autostart, "AUT-001", Severity::Low),
        ] {
            let mut v = base.clone();
            v.push(extra);
            let after = run(&v)
                .into_iter()
                .find(|i| i.component == before.component)
                .unwrap();
            assert!(after.risk >= before.risk && after.category >= before.category);
        }
    }

    #[test]
    fn unknown_context_does_not_lower_and_poor_raises() {
        let w = Weights::builtin();
        let c = RiskConfig::builtin();
        let s = [sig(Component::Autostart, "AUT-001", Severity::Low)];
        let none = assess_signals(&s, &[], &w, &c)[0].risk;
        let unknown = assess_signals(
            &s,
            &[(Some(Component::Autostart), Context::default())],
            &w,
            &c,
        )[0]
        .risk;
        let poor = Context {
            reputation: Reputation::Poor,
            data: DataCriticality::Unknown,
        };
        let raised = assess_signals(&s, &[(Some(Component::Autostart), poor)], &w, &c)[0].risk;
        assert_eq!(none, unknown);
        assert!(raised > none);
        // Контекст чужого компонента не действует; дубль записи не удваивает.
        let other = assess_signals(&s, &[(Some(Component::Defender), poor)], &w, &c)[0].risk;
        assert_eq!(other, none);
        let twice = assess_signals(
            &s,
            &[
                (Some(Component::Autostart), poor),
                (Some(Component::Autostart), poor),
            ],
            &w,
            &c,
        )[0]
        .risk;
        assert_eq!(twice, raised);
    }

    #[test]
    fn context_of_any_component_applies_to_object_incident() {
        let w = Weights::builtin();
        let c = RiskConfig::builtin();
        let s = [
            (Component::Autostart, "AUT-002", Severity::Info),
            (Component::Network, "NET-001", Severity::Low),
        ]
        .map(|(comp, rule, sev)| Signal {
            object: Some("c:\\x.exe".into()),
            ..sig(comp, rule, sev)
        });
        let poor = Context {
            reputation: Reputation::Poor,
            data: DataCriticality::Unknown,
        };
        let base = assess_signals(&s, &[], &w, &c);
        assert_eq!(base.len(), 1);
        let raised = assess_signals(&s, &[(Some(Component::Network), poor)], &w, &c);
        assert!(raised[0].risk > base[0].risk);
    }

    #[test]
    fn category_never_below_worst_severity() {
        for (sev, cat) in [
            (Severity::Medium, Category::Medium),
            (Severity::High, Category::High),
            (Severity::Critical, Category::Critical),
        ] {
            assert!(run(&[sig(Component::Network, "X-1", sev)])[0].category >= cat);
        }
    }

    #[test]
    fn notices_are_record_recommend_warn_and_texts_are_honest() {
        assert_eq!(Category::Low.notice(), Notice::Record);
        assert_eq!(Category::Medium.notice(), Notice::Recommend);
        assert_eq!(Category::High.notice(), Notice::Warn);
        assert_eq!(Category::Critical.notice(), Notice::Warn);
        for c in [Category::Medium, Category::High, Category::Critical] {
            let t = c.text_ru();
            assert!(
                t.contains("не значит") || t.contains("не доказательство"),
                "{t}"
            );
        }
        for c in [Category::High, Category::Critical] {
            assert!(c.text_ru().contains("не доказательство"));
            assert!(!c.text_ru().contains("несколько"));
        }
    }

    /// T-0199: состояние угрозы решает, какое правило сработает и влияет ли она на итог; важность — уровень Defender.
    #[test]
    fn resolved_threat_does_not_affect_the_result() {
        use crate::report::{build_report, ReportInput};
        use guardian_shared_types::{parse_security_event, ReportStatus};
        let run = |state: &str, sev: &str| {
            let w = Weights::builtin();
            let ev = parse_security_event(&format!(
                r#"{{"schema_version":"2.0","event_id":"00000000-0000-4000-8000-000000000000","occurred_at":"2026-12-20T10:00:00Z","kind":"threat_detected","component":"defender","severity":"{sev}","anonymized":true,"threat":{{"state":"{state}","category":"trojan"}}}}"#
            ))
            .unwrap();
            let input = ReportInput {
                report_id: "44444444-4444-4444-8444-444444444444".into(),
                generated_at: "2026-12-20T10:05:00Z".into(),
                events: vec![ev],
                checked: w.required_components.clone(),
                incomplete: vec![],
                defender_summary: None,
            };
            let r = build_report(&crate::Engine::builtin(), &w, input).unwrap();
            let a = assess(&r, &[], &w, &RiskConfig::builtin());
            let f = &r.findings()[0];
            assert_eq!((r.findings().len(), f.points()), (1, 0));
            let (rule, sev) = (f.rule_id().to_owned(), f.severity());
            (rule, sev, r.status(), a.threat_reported, a.overall)
        };
        for (state, rule) in [("active", "THR-001"), ("unknown", "THR-002")] {
            assert_eq!(
                run(state, "critical"),
                (
                    rule.into(),
                    Severity::Critical,
                    ReportStatus::Attention,
                    true,
                    Category::Critical
                )
            );
            assert_eq!(
                run(state, "low"),
                (
                    rule.into(),
                    Severity::Low,
                    ReportStatus::Attention,
                    true,
                    Category::Medium
                )
            );
        }
        assert_eq!(
            run("resolved", "critical"),
            (
                "THR-003".into(),
                Severity::Info,
                ReportStatus::Ok,
                false,
                Category::Low
            )
        );
    }

    /// T-0094, обход: правило info/low покрывает событие угрозы, признак THREAT не добавляется, остаётся низкая
    /// находка. Без пола по `threat_reported` категория была бы Low. (Здесь, а не в `tests/`: `Engine::from_json`
    /// намеренно не `pub` — правила приходят только из сборки.)
    #[test]
    fn threat_covered_by_low_rule_still_floors_at_medium() {
        use crate::report::{build_report, ReportInput};
        use crate::Engine;
        use guardian_shared_types::parse_security_event;
        for sev in ["info", "low"] {
            let engine = Engine::from_json(&format!(
                r#"[{{"id":"X-001","title":"t","severity":"{sev}","reason":"r","when":{{"kind":"threat_detected"}}}}]"#
            ))
            .unwrap();
            let w = Weights::builtin();
            let ev = parse_security_event(&format!(
                r#"{{"schema_version":"2.0","event_id":"00000000-0000-4000-8000-000000000000","occurred_at":"2026-12-20T10:00:00Z","kind":"threat_detected","component":"defender","severity":"{sev}","anonymized":true}}"#
            ))
            .unwrap();
            let report = build_report(
                &engine,
                &w,
                ReportInput {
                    report_id: "44444444-4444-4444-8444-444444444444".into(),
                    generated_at: "2026-12-20T10:05:00Z".into(),
                    events: vec![ev],
                    checked: w.required_components.clone(),
                    incomplete: vec![],
                    defender_summary: None,
                },
            )
            .unwrap();
            let threat_id = report.events()[0].event_id();
            assert!(
                report
                    .findings()
                    .iter()
                    .any(|f| f.rule_id() == "X-001" && f.event_id() == Some(threat_id)),
                "{sev}: находка должна ссылаться на событие угрозы"
            );
            let a = assess(&report, &[], &w, &RiskConfig::builtin());
            assert!(a.threat_reported, "{sev}");
            assert!(a.incidents.iter().all(|i| i.rule_ids == ["X-001"]), "{sev}");
            assert!(a.overall >= Category::Medium, "{sev}");
        }
    }
}
