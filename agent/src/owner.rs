//! Чей отчёт (УГ-13): SID учётной записи, в сеансе которой собраны данные, хранится рядом с отчётом, а не в нём.
//! В [`ScanReport`] поля для SID нет, поэтому в ответ по IPC, в выгрузку и в пакеты облака он попасть не может.
//! Из службы отчёт уходит только через [`OwnedReport::for_viewer`]: данные компьютера видят все, данные пользователя —
//! только та же учётная запись. Что к чему относится — `data_scope` (shared-types).
// data-inventory: DI-011 (docs/DATA_INVENTORY.md)

use guardian_rules_engine::report::visible_report;
use guardian_shared_types::ScanReport;
use std::fmt;

/// Кому принадлежат данные пользователя одного отчёта.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Owner {
    /// `None` — учётную запись определить не удалось: данные пользователя не видит никто.
    sid: Option<String>,
    /// События, собранные в этом сеансе, но о записях другой учётной записи
    /// (`ReportPart::foreign`): из этого отчёта их не видит никто.
    foreign: Vec<String>,
}

/// SID учётной записи пользователя (локальная, доменная, Microsoft — `S-1-5-21-…`; Entra ID — `S-1-12-1-…`), а не
/// службы или SYSTEM.
pub(crate) fn is_user_sid(s: &str) -> bool {
    s.len() <= 184
        && ["S-1-5-21-", "S-1-12-1-"]
            .iter()
            .any(|p| s.strip_prefix(p).is_some_and(|r| !r.is_empty()))
        && s[2..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
}

impl Owner {
    /// SID не учётной записи пользователя — как неизвестный.
    pub fn new(sid: Option<String>, foreign: Vec<String>) -> Self {
        Self {
            sid: sid.filter(|s| is_user_sid(s)),
            foreign,
        }
    }

    /// Учётная запись сеанса по опросам консоли (номер сеанса, SID) до и после сбора: сменились или неизвестны — `None`.
    // ponytail: два опроса; уход и возврат того же пользователя внутри одной проверки не виден — опрашивать у каждого
    // этапа, если понадобится.
    pub fn of_session(
        before: Option<(u32, String)>,
        after: Option<(u32, String)>,
    ) -> Option<String> {
        before
            .filter(|b| after.as_ref() == Some(b) && is_user_sid(&b.1))
            .map(|(_, sid)| sid)
    }

    pub fn sid(&self) -> Option<&str> {
        self.sid.as_deref()
    }

    pub fn foreign(&self) -> &[String] {
        &self.foreign
    }

    /// Учётная запись `viewer` — та, в сеансе которой собраны данные.
    pub fn is(&self, viewer: &str) -> bool {
        self.sid() == Some(viewer)
    }

    fn sees(&self, viewer: &str, event: Option<&str>) -> bool {
        self.is(viewer) && event.is_none_or(|id| !self.foreign.iter().any(|f| f == id))
    }
}

/// Сеансы, открытые во время сбора: одно правило для всех источников, у данных которых есть процесс или сеанс (УГ-13).
/// Номера живут только в памяти: в событие, отчёт и журнал не попадают.
pub struct Sessions {
    console: Option<u32>,
    /// Кроме сеанса консоли и служб, других сеансов не было ни в одном снимке.
    alone: bool,
}

impl Sessions {
    /// `snapshots` — номера сеансов всех процессов в каждом снимке. Снимок без сеанса консоли не прочитан: он не
    /// доказывает, что других сеансов нет.
    pub fn new(console: Option<u32>, snapshots: &[Vec<u32>]) -> Self {
        let alone = console.is_some_and(|c| {
            !snapshots.is_empty()
                && snapshots
                    .iter()
                    .all(|s| s.contains(&c) && s.iter().all(|n| *n == 0 || *n == c))
        });
        Self { console, alone }
    }

    /// Данные не той учётной записи, что за консолью, или неизвестно чьи. Сеанс 0 (службы) — по `data_scope`, как
    /// прочие данные проверки. `session` не определён — «значит, текущий пользователь», только если сеанс один.
    pub fn is_foreign(&self, session: Option<u32>) -> bool {
        match (self.console, session) {
            (None, _) => true,
            (Some(c), Some(s)) => s != 0 && s != c,
            (Some(_), None) => !self.alone,
        }
    }
}

/// SID в журнал и тексты ошибок не попадает.
impl fmt::Debug for Owner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.sid.is_some() {
            "Owner(известен)"
        } else {
            "Owner(неизвестен)"
        })
    }
}

/// Отчёт службы вместе с владельцем данных пользователя. Чтение полей отчёта — для самой службы; наружу —
/// [`OwnedReport::for_viewer`].
#[derive(Clone, PartialEq)]
pub struct OwnedReport {
    owner: Owner,
    report: ScanReport,
}

/// Данных отчёта в выводе нет: только известен ли владелец.
impl fmt::Debug for OwnedReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OwnedReport").field(&self.owner).finish()
    }
}

impl OwnedReport {
    pub fn new(report: ScanReport, owner: Owner) -> Self {
        Self { owner, report }
    }

    pub fn owner(&self) -> &Owner {
        &self.owner
    }

    /// Отчёт целиком, с данными пользователя, — только для самой службы (запись в файл, журнал, сборка). Наружу его
    /// отдавать нельзя, поэтому вне крейта он недоступен, и неявно (`Deref`) отчёт не раскрывается.
    pub(crate) fn whole(&self) -> &ScanReport {
        &self.report
    }

    /// Отчёт для учётной записи `viewer` (SID клиента из токена подключения). Скрытое отмечено `other_account_data`.
    pub fn for_viewer(&self, viewer: &str) -> ScanReport {
        visible_report(&self.report, |event| self.owner.sees(viewer, event))
    }
}

/// Отчёт без сведений о владельце (прежний формат, CLI).
impl From<ScanReport> for OwnedReport {
    fn from(report: ScanReport) -> Self {
        Self::new(report, Owner::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "S-1-5-21-1-2-3-1001";
    const B: &str = "S-1-5-21-1-2-3-1002";

    #[test]
    fn owner_is_known_only_if_the_session_did_not_change() {
        let s = |v: &str| Some((1, v.to_owned()));
        assert_eq!(Owner::of_session(s(A), s(A)), Some(A.to_owned()));
        // Тот же пользователь в другом сеансе.
        assert_eq!(Owner::of_session(s(A), Some((2, A.to_owned()))), None);
        assert_eq!(Owner::of_session(s(A), s(B)), None);
        assert_eq!(Owner::of_session(s(A), None), None);
        assert_eq!(Owner::of_session(None, s(A)), None);
        assert_eq!(Owner::of_session(None, None), None);
    }

    #[test]
    fn unknown_session_is_own_only_if_no_other_is_open() {
        let one = Sessions::new(Some(1), &[vec![0, 1], vec![1, 0, 1]]);
        assert!(!one.is_foreign(Some(1)) && !one.is_foreign(Some(0)) && !one.is_foreign(None));
        assert!(one.is_foreign(Some(2)));
        for snapshots in [
            &[vec![0, 1, 2], vec![0, 1]][..],
            &[vec![0, 1], vec![0, 1, 2]],
            // Снимок не прочитан.
            &[vec![0, 1], vec![]],
            &[vec![0], vec![0, 1]],
            &[],
        ] {
            let s = Sessions::new(Some(1), snapshots);
            assert!(
                s.is_foreign(None) && !s.is_foreign(Some(1)),
                "{snapshots:?}"
            );
        }
        let nobody = Sessions::new(None, &[vec![0, 1], vec![0, 1]]);
        assert!(
            nobody.is_foreign(Some(1)) && nobody.is_foreign(Some(0)) && nobody.is_foreign(None)
        );
    }

    #[test]
    fn only_user_account_sids_own_data_and_debug_hides_them() {
        for bad in ["", "S-1-5-18", "S-1-5-21-", "S-1-5-21-1;x", "Ivan"] {
            let o = Owner::new(Some(bad.into()), vec![]);
            assert!(o.sid().is_none() && !o.is(bad), "{bad}");
        }
        let o = Owner::new(Some(A.into()), vec![]);
        assert!(o.is(A) && !o.is(B) && !o.is(""));
        assert!(Owner::new(Some("S-1-12-1-5-6-7-8".into()), vec![])
            .sid()
            .is_some());
        assert!(!format!("{o:?}").contains("S-1-"));
    }
}
