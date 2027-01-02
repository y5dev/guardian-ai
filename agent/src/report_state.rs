//! Состояние отчёта службы — один владелец (T-0022). Здесь и только здесь решается, какой отчёт «последний»:
//! его меняют две стороны — полная проверка ([`LiveReport::complete`]) и перепроверка брандмауэра при смене сети
//! (`network_watch` → [`LiveReport::publish_firewall`]). Оба вызова идут под одним замком; вклад брандмауэра с более
//! старой меткой ([`LiveReport::stamp`]) не заменяет более свежий, в каком бы порядке вызовы ни пришли.
//!
//! Хранятся вклады сборщиков, а не готовый отчёт: при любой смене отчёт собирается заново теми же `build_report`
//! (оценка и находки не расходятся с вкладами). Отчёт появляется только после первой полной проверки: перепроверка
//! брандмауэра до неё лишь запоминается — иначе «отчёт» состоял бы из одного компонента.
// data-inventory: DI-011 (docs/DATA_INVENTORY.md)

use crate::owner::{OwnedReport, Owner};
use crate::part::ReportPart;
use guardian_rules_engine::report::{build_report, ReportInput, Weights};
use guardian_rules_engine::{vulns, Engine};
use guardian_shared_types::{DefenderSummary, Error, ScanReport, VulnerabilityCheck};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

/// Вклады, собранные одной полной проверкой. Брандмауэр — отдельно и с меткой: его же обновляет перепроверка.
#[derive(Debug, Default)]
pub struct Parts {
    pub firewall: Option<(u64, ReportPart)>,
    pub other: Vec<ReportPart>,
    /// Сводка Defender этой проверки (T-0137); `None` — сводки нет, в отчёте поля не будет.
    pub defender: Option<DefenderSummary>,
    /// Сопоставление программ с данными об уязвимостях (T-0155); `None` — согласия на загрузку нет.
    pub vulnerabilities: Option<VulnerabilityCheck>,
    /// Чьи данные пользователя в этой проверке (УГ-13); по умолчанию — неизвестно.
    pub owner: Owner,
}

#[derive(Default)]
struct Inner {
    /// Вклады последней завершённой полной проверки; `None` — полной проверки ещё не было.
    other: Option<Vec<ReportPart>>,
    /// Сводка Defender последней полной проверки (перепроверка брандмауэра её не меняет).
    defender: Option<DefenderSummary>,
    /// Уязвимости программ из последней полной проверки (перепроверка брандмауэра их не меняет).
    vulnerabilities: Option<VulnerabilityCheck>,
    /// Вклад брандмауэра и метка его сбора: побеждает более свежая.
    firewall: Option<(u64, ReportPart)>,
    /// Владелец данных последней полной проверки: перепроверка брандмауэра читает только данные компьютера.
    owner: Owner,
    report: Option<Arc<OwnedReport>>,
    /// Время последней полной проверки: перепроверка брандмауэра обновляет только его вклад, остальное в отчёте
    /// остаётся от этой проверки — `generated_at` не должен выдавать его за свежее.
    scanned_at: String,
}

pub struct LiveReport {
    start: Instant,
    inner: Mutex<Inner>,
}

impl Default for LiveReport {
    fn default() -> Self {
        Self::new()
    }
}

/// Отчёт из вкладов; ошибка — только если результат не проходит схему.
fn assemble(
    other: &[ReportPart],
    firewall: Option<&ReportPart>,
    defender: Option<&DefenderSummary>,
    vulnerabilities: Option<&VulnerabilityCheck>,
    now: &str,
    report_id: String,
) -> Result<ScanReport, Error> {
    let (mut events, mut checked, mut incomplete) = (Vec::new(), Vec::new(), Vec::new());
    for p in other.iter().chain(firewall) {
        p.clone()
            .merge_into(&mut events, &mut checked, &mut incomplete);
    }
    let report = build_report(
        &Engine::builtin(),
        &Weights::builtin(),
        ReportInput {
            report_id,
            generated_at: now.to_owned(),
            events,
            checked,
            incomplete,
            defender_summary: defender.cloned(),
        },
    )?;
    match vulnerabilities {
        Some(v) => vulns::attach(&report, v.clone()),
        None => Ok(report),
    }
}

impl LiveReport {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
            inner: Mutex::new(Inner::default()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // Отравленный замок: вклады целы (запись — присваивание после успешной сборки), берём как есть.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Метка «сейчас» для сравнения свежести: миллисекунды от запуска (монотонные часы, не зависят от перевода
    /// системного времени). Брать сразу после сбора данных.
    pub fn stamp(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Последний отчёт целиком — для службы; клиенту — только `OwnedReport::for_viewer`.
    pub fn latest(&self) -> Option<Arc<OwnedReport>> {
        self.lock().report.clone()
    }

    /// Итог полной проверки заменяет вклады и собирает отчёт. Брандмауэр из проверки не затирает более свежую
    /// перепроверку. Ошибка сборки состояние не меняет.
    pub fn complete(
        &self,
        parts: Parts,
        now: &str,
        new_id: impl FnOnce() -> String,
    ) -> Result<Arc<OwnedReport>, Error> {
        let mut g = self.lock();
        let firewall = match (parts.firewall, g.firewall.clone()) {
            (Some(new), Some(old)) => Some(if new.0 >= old.0 { new } else { old }),
            (new, old) => new.or(old),
        };
        let report = assemble(
            &parts.other,
            firewall.as_ref().map(|(_, p)| p),
            parts.defender.as_ref(),
            parts.vulnerabilities.as_ref(),
            now,
            new_id(),
        )?;
        let report = Arc::new(OwnedReport::new(report, parts.owner.clone()));
        g.owner = parts.owner;
        g.other = Some(parts.other);
        g.defender = parts.defender;
        g.vulnerabilities = parts.vulnerabilities;
        g.scanned_at = now.to_owned();
        g.firewall = firewall;
        g.report = Some(report.clone());
        Ok(report)
    }

    /// Перепроверенный брандмауэр заменяет устаревшую оценку, если его метка не старше текущей; `generated_at` нового
    /// отчёта остаётся временем полной проверки. Возвращает новый
    /// отчёт; `None` — вклад старее имеющегося (отброшен) или полной проверки ещё не было (запомнен до неё).
    pub fn publish_firewall(
        &self,
        at: u64,
        part: ReportPart,
        new_id: impl FnOnce() -> String,
    ) -> Result<Option<Arc<OwnedReport>>, Error> {
        let mut g = self.lock();
        if g.firewall.as_ref().is_some_and(|(cur, _)| at < *cur) {
            return Ok(None);
        }
        let report = match &g.other {
            Some(other) => Some(Arc::new(OwnedReport::new(
                assemble(
                    other,
                    Some(&part),
                    g.defender.as_ref(),
                    g.vulnerabilities.as_ref(),
                    &g.scanned_at,
                    new_id(),
                )?,
                g.owner.clone(),
            ))),
            None => None,
        };
        g.firewall = Some((at, part));
        if let Some(r) = &report {
            g.report = Some(r.clone());
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::part;
    use guardian_shared_types::Component;
    use std::sync::Barrier;
    use std::thread;

    const NOW: &str = "2026-12-20T10:00:00Z";

    fn id() -> String {
        "00000000-0000-4000-8000-000000000001".into()
    }

    fn fw_ok() -> ReportPart {
        ReportPart {
            checked: Some(Component::Firewall),
            ..ReportPart::default()
        }
    }

    fn fw_failed() -> ReportPart {
        part::failed(Component::Firewall, NOW, id()).unwrap()
    }

    fn scan(fw: Option<(u64, ReportPart)>) -> Parts {
        Parts {
            firewall: fw,
            other: vec![ReportPart {
                checked: Some(Component::Defender),
                ..ReportPart::default()
            }],
            defender: None,
            vulnerabilities: None,
            owner: Owner::default(),
        }
    }

    fn firewall_checked(r: &ScanReport) -> bool {
        r.checked_components().contains(&Component::Firewall)
    }

    #[test]
    fn no_report_before_first_full_scan_even_after_firewall_recheck() {
        let s = LiveReport::new();
        assert_eq!(s.publish_firewall(5, fw_ok(), id).unwrap(), None);
        assert!(s.latest().is_none());
        // Запомненный вклад войдёт в первый отчёт.
        let r = s.complete(scan(None), NOW, id).unwrap();
        assert!(firewall_checked(r.whole()));
    }

    /// T-0137: сводка Defender полной проверки — в отчёте; перепроверка брандмауэра её не теряет; проверка без
    /// сводки даёт отчёт без поля.
    #[test]
    fn defender_summary_goes_into_report_and_survives_firewall_recheck() {
        use guardian_shared_types::{DefenderSummary, RealtimeState};
        let s = LiveReport::new();
        let sum = DefenderSummary::new(RealtimeState::Off, Some(3)).unwrap();
        let mut parts = scan(None);
        parts.defender = Some(sum.clone());
        let r = s.complete(parts, NOW, id).unwrap();
        assert_eq!(r.whole().defender_summary(), Some(&sum));
        let fresh = s.publish_firewall(20, fw_ok(), id).unwrap().unwrap();
        assert_eq!(fresh.whole().defender_summary(), Some(&sum));
        let next = s.complete(scan(None), NOW, id).unwrap();
        assert_eq!(next.whole().defender_summary(), None);
    }

    /// T-0155: уязвимости — в отчёте, перепроверка брандмауэра их не теряет; проверка без согласия — отчёт без них.
    #[test]
    fn vulnerabilities_go_into_report_and_survive_firewall_recheck() {
        let s = LiveReport::new();
        let check = vulns::check(&[], None, &[], 0).unwrap();
        let mut parts = scan(None);
        parts.vulnerabilities = Some(check.clone());
        let r = s.complete(parts, NOW, id).unwrap();
        assert_eq!(r.whole().vulnerabilities(), Some(&check));
        let fresh = s.publish_firewall(20, fw_ok(), id).unwrap().unwrap();
        assert_eq!(fresh.whole().vulnerabilities(), Some(&check));
        let next = s.complete(scan(None), NOW, id).unwrap();
        assert_eq!(next.whole().vulnerabilities(), None);
    }

    #[test]
    fn rechecked_firewall_replaces_stale_assessment() {
        let s = LiveReport::new();
        let first = s.complete(scan(Some((10, fw_failed()))), NOW, id).unwrap();
        assert!(!firewall_checked(first.whole()));
        let fresh = s.publish_firewall(20, fw_ok(), id).unwrap().unwrap();
        assert!(firewall_checked(fresh.whole()));
        assert!(firewall_checked(s.latest().unwrap().whole()));
    }

    #[test]
    fn older_firewall_stamp_never_replaces_newer() {
        let s = LiveReport::new();
        s.complete(scan(Some((20, fw_ok()))), NOW, id).unwrap();
        // Перепроверка, собранная раньше, пришла позже.
        assert_eq!(s.publish_firewall(10, fw_failed(), id).unwrap(), None);
        assert!(firewall_checked(s.latest().unwrap().whole()));
        // И наоборот: проверка со старым брандмауэром не затирает свежую перепроверку.
        s.publish_firewall(30, fw_failed(), id).unwrap();
        assert!(!firewall_checked(s.latest().unwrap().whole()));
        let r = s.complete(scan(Some((25, fw_ok()))), NOW, id).unwrap();
        assert!(
            !firewall_checked(r.whole()),
            "перепроверка (30) свежее проверки (25)"
        );
    }

    /// Гонка основной проверки и перепроверки: в каком бы порядке потоки ни дошли до замка, итог один — побеждает
    /// вклад с более свежей меткой.
    #[test]
    fn race_of_scan_and_recheck_keeps_newest_firewall() {
        for _ in 0..200 {
            let s = Arc::new(LiveReport::new());
            let gate = Arc::new(Barrier::new(2));
            let (a, ga) = (s.clone(), gate.clone());
            let scan_thread = thread::spawn(move || {
                ga.wait();
                a.complete(scan(Some((10, fw_ok()))), NOW, id).unwrap();
            });
            let (b, gb) = (s.clone(), gate.clone());
            let recheck = thread::spawn(move || {
                gb.wait();
                b.publish_firewall(20, fw_failed(), id).unwrap();
            });
            scan_thread.join().unwrap();
            recheck.join().unwrap();
            let r = s.latest().expect("полная проверка завершилась");
            assert!(!firewall_checked(r.whole()), "победила более старая оценка");
        }
    }

    #[test]
    fn failed_build_keeps_previous_state() {
        let s = LiveReport::new();
        s.complete(scan(None), NOW, id).unwrap();
        let before = s.latest().unwrap();
        // Пустой идентификатор не проходит схему.
        assert!(s.complete(scan(None), NOW, String::new).is_err());
        assert_eq!(s.latest().unwrap(), before);
    }
}
