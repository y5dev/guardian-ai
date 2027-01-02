//! IPC десктоп ↔ служба (граница Г2 в docs/THREAT_MODEL.md, УГ-01/02/06).
//!
//! Одно соединение — одна команда: служба шлёт `IpcHello` (одноразовый токен + снимок), клиент отвечает `IpcRequest`
//! с этим токеном, снимком и командой из закрытого перечня, служба — `IpcResponse`. Все сообщения проходят
//! `parse_*`/`validate()` из shared-types; размер сообщения ограничен `MAX_MESSAGE`, каждое чтение и запись — `IO_TIMEOUT`.
//! Канал Windows (DACL, проверка сторон, таймауты) — модуль [`pipe`].

use guardian_shared_types::{
    parse_ipc_request, CloudDevice, Error, IpcCommand, IpcError, IpcHello, IpcResponse,
    NotificationChange, NotificationOff, ReportState, ScanReport, SchemaVersion, SecurityEvent,
    ServiceState, Severity, VulnerabilityCheck, MAX_DOCUMENT_BYTES,
};
use std::collections::HashSet;
use std::io;
use std::time::{Duration, Instant};

pub mod elevation;
pub mod fix;
#[cfg(windows)]
pub mod pipe;

/// Типы действий — для клиентов канала (десктоп), без отдельной зависимости.
pub use guardian_shared_types::{
    ActionId, ActionOutcome, ActionRecord, CloudDevice as CloudDeviceState, History,
    IpcError as Refusal, NotificationCategory, NotificationChange as Change, NotificationChoice,
    NotificationOff as Off, UpdateChecks, UpdateResult, UpdateStatus,
};

/// Имя службы в SCM: по нему клиент проверяет, что сервер канала — наша служба.
pub const SERVICE_NAME: &str = "GuardianAI";
/// Версия протокола — в имени канала и в `schema_version` каждого сообщения.
pub const PIPE_NAME: &str = r"\\.\pipe\GuardianAI.ipc.v1";
/// Предел размера одного сообщения (байт); больше — соединение разрывается без ответа.
pub const MAX_MESSAGE: usize = 4096;
/// Предел размера ответа службы на `latest_report` — и только его: запрос, `IpcHello` и остальные ответы
/// ограничены `MAX_MESSAGE`. Равен пределу разбора документа shared-types и с запасом выше самого большого
/// `ScanReport`, допустимого схемой (тест `worst_case_report_fits_with_margin`). Не помещается — служба урезает
/// `events` (см. [`Session::answer`]), а не растягивает лимит.
pub const MAX_REPORT_MESSAGE: usize = MAX_DOCUMENT_BYTES;
/// Таймаут каждой операции чтения/записи.
pub const IO_TIMEOUT: Duration = Duration::from_secs(3);
/// Срок жизни токена от `IpcHello` до `IpcRequest`.
pub const TOKEN_TTL: Duration = Duration::from_secs(5);

/// Что служба отвечает на команды отчёта. Все методы — быстрые и не блокируют поток обслуживания канала: проверка
/// идёт в отдельном потоке службы, здесь только запуск, отмена и чтение готового.
///
/// `client_sid` — SID клиента из токена его подключения ([`pipe`]), а не из сообщения: в запросе такого поля нет.
/// Бэкенд отдаёт данные пользователя только учётной записи, в сеансе которой они собраны (УГ-13).
pub trait ReportBackend: Sync {
    fn latest_report(&self, client_sid: &str) -> ReportAnswer;
    fn rescan(&self) -> ReportAnswer;
    fn cancel_scan(&self) -> ReportAnswer;
    /// История находок по сохранённым отчётам (T-0039). Без хранилища — пустая.
    fn history(&self, _client_sid: &str) -> History {
        History::new(Vec::new(), Vec::new(), false, None).expect("пустая история проходит схему")
    }
    /// Дано ли согласие на загрузку данных об уязвимостях (T-0155).
    fn threat_data(&self) -> bool {
        false
    }
    /// Состояние обновлений программы (T-0116), только чтение: разрешить или запретить проверку, как и установить
    /// обновление, по IPC нельзя. `None` — обновлений у службы нет.
    fn updates(&self) -> Option<UpdateStatus> {
        None
    }
    /// Отчёт записан в канал клиенту.
    fn delivered(&self, _report: &ScanReport) {}
}

/// Ответ бэкенда: код состояния, отчёт (если он есть и к состоянию применим) и прогресс идущей проверки, 0–100.
#[derive(Debug, Clone, PartialEq)]
pub struct ReportAnswer {
    pub state: ReportState,
    pub report: Option<ScanReport>,
    pub progress: Option<u32>,
}

impl ReportAnswer {
    pub fn state(state: ReportState) -> Self {
        Self {
            state,
            report: None,
            progress: None,
        }
    }
}

/// Бэкенд без отчётов: на всё отвечает `no_report` (тесты протокола и сервер без сборщиков).
pub struct NoReports;

impl ReportBackend for NoReports {
    fn latest_report(&self, _client_sid: &str) -> ReportAnswer {
        ReportAnswer::state(ReportState::NoReport)
    }
    fn rescan(&self) -> ReportAnswer {
        ReportAnswer::state(ReportState::NoReport)
    }
    fn cancel_scan(&self) -> ReportAnswer {
        ReportAnswer::state(ReportState::NoReport)
    }
}

/// Журнал действий для команды `action_log` (T-0033). Действий служба не выполняет: исправления делает отдельный
/// помощник с окном подтверждения Windows (`guardian-fix.exe`, модуль [`fix`]); служба только читает его журнал.
pub trait ActionJournal: Sync {
    /// Записи журнала, от старых к новым.
    fn log(&self) -> Vec<ActionRecord>;
}

/// Журнала нет: ответ `action_log` — пустой список.
pub struct NoJournal;

impl ActionJournal for NoJournal {
    fn log(&self) -> Vec<ActionRecord> {
        Vec::new()
    }
}

/// Сколько последних записей журнала уходит в ответе `action_log` (предел схемы): ответ не больше `MAX_MESSAGE`.
pub const MAX_LOG: usize = 20;

/// Данные службы на устройстве: страницы истории отчётов для экспорта и удаление учётных данных облака (T-0044), какие
/// уведомления выключены (T-0196). Только локальные файлы службы, без сети.
pub trait LocalData: Sync {
    /// Отчёты истории от старых к новым, начиная с файла номер `offset`, пока сумма размеров прочитанных файлов не
    /// больше `budget` (хотя бы один файл). Файл, который не прошёл разбор схемой, пропускается. `None` — историю
    /// прочитать не удалось (нет каталога и т. п.): клиент скажет «не удалось», а не «история пуста».
    /// `client_sid` — как у [`ReportBackend`].
    fn export_page(&self, client_sid: &str, offset: usize, budget: usize) -> Option<HistoryPage>;
    fn forget_device(&self) -> CloudDevice;
    /// Что выключено у учётной записи `client_sid`; пусто — включено всё.
    fn notifications_off(&self, _client_sid: &str) -> Vec<NotificationOff> {
        Vec::new()
    }
    /// Меняет настройку учётной записи `client_sid` и возвращает новую. Отказ ([`IpcError::NotSaved`],
    /// [`IpcError::TooOften`]) — настройка прежняя.
    fn set_notifications(
        &self,
        _client_sid: &str,
        _change: &NotificationChange,
    ) -> Result<Vec<NotificationOff>, IpcError> {
        Err(IpcError::NotSaved)
    }
}

/// Страница истории: отчёты с номерами их файлов, всего файлов, номер следующего файла (`None` — дальше нет).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct HistoryPage {
    pub reports: Vec<(usize, ScanReport)>,
    pub total: usize,
    pub next: Option<usize>,
}

/// Нет ни истории, ни учётных данных облака (тесты протокола).
pub struct NoLocalData;

impl LocalData for NoLocalData {
    fn export_page(
        &self,
        _client_sid: &str,
        _offset: usize,
        _budget: usize,
    ) -> Option<HistoryPage> {
        Some(HistoryPage::default())
    }
    fn forget_device(&self) -> CloudDevice {
        CloudDevice::None
    }
}

/// Сколько байт файлов служба читает на одну страницу `export_history`: половина `MAX_REPORT_MESSAGE` — запас на
/// конверт; файл (с отступами) не меньше своей компактной записи в ответе.
pub const HISTORY_BUDGET: usize = MAX_REPORT_MESSAGE / 2;
/// Предел `offset`, `export_total` и `export_next` в схеме.
const MAX_HISTORY: usize = 5000;

/// Серверная сторона одного соединения. Токен одноразовый по построению: [`Session::answer`] поглощает `self`,
/// а токен действителен только в своём соединении — перехваченный запрос нельзя повторить ни здесь, ни в другом.
pub struct Session {
    token: String,
    snapshot: String,
    issued: Instant,
}

impl Session {
    /// `snapshot_id` — идентификатор текущего снимка состояния службы (UUID из [`new_uuid`]).
    pub fn new(snapshot_id: &str) -> io::Result<(Self, IpcHello)> {
        let mut b = [0u8; 16];
        random(&mut b)?;
        let token: String = b.iter().map(|x| format!("{x:02x}")).collect();
        let hello = IpcHello::new(SchemaVersion::V20, token.clone(), snapshot_id.to_owned())
            .map_err(invalid)?;
        let s = Self {
            token,
            snapshot: snapshot_id.to_owned(),
            issued: Instant::now(),
        };
        Ok((s, hello))
    }

    /// Ответ без журнала действий (`action_log` — пустой список) клиенту, чья учётная запись неизвестна: данных
    /// пользователя в нём нет.
    pub fn answer(
        self,
        request: &[u8],
        current_snapshot: &str,
        reports: &dyn ReportBackend,
    ) -> IpcResponse {
        self.answer_with(
            request,
            current_snapshot,
            "",
            reports,
            &NoJournal,
            &NoLocalData,
        )
    }

    /// Ответ на запрос клиента. `current_snapshot` — снимок службы на момент исполнения: если состояние изменилось
    /// после `IpcHello`, команда отклоняется. `client_sid` — SID клиента из токена его подключения (пустой —
    /// неизвестен). Ошибки — фиксированные коды, без входных данных.
    pub fn answer_with(
        self,
        request: &[u8],
        current_snapshot: &str,
        client_sid: &str,
        reports: &dyn ReportBackend,
        journal: &dyn ActionJournal,
        local: &dyn LocalData,
    ) -> IpcResponse {
        let full = |state, report, error, log, cloud| {
            IpcResponse::new(
                SchemaVersion::V20,
                current_snapshot.to_owned(),
                state,
                report,
                None,
                None,
                error,
                None,
                log,
                None,
                None,
                None,
                cloud,
                None,
                None,
                None,
            )
            .expect("снимок службы — валидный UUID, журнал не длиннее MAX_LOG")
        };
        let reply = |state, report, error| full(state, report, error, None, None);
        let req = match std::str::from_utf8(request) {
            Ok(s) if s.len() <= MAX_MESSAGE => parse_ipc_request(s),
            _ => return reply(None, None, Some(IpcError::BadRequest)),
        };
        let Ok(req) = req else {
            return reply(None, None, Some(IpcError::BadRequest));
        };
        if self.issued.elapsed() > TOKEN_TTL || !same(req.token(), &self.token) {
            return reply(None, None, Some(IpcError::BadToken));
        }
        if req.snapshot_id() != self.snapshot || self.snapshot != current_snapshot {
            return reply(None, None, Some(IpcError::StaleSnapshot));
        }
        // Номер страницы — только у экспорта истории; у остальных команд параметров нет.
        if req.offset().is_some() && req.command() != IpcCommand::ExportHistory {
            return reply(None, None, Some(IpcError::BadRequest));
        }
        // Что включить или выключить — только у `set_notifications`, и без этого она не имеет смысла.
        if req.notifications().is_some() != (req.command() == IpcCommand::SetNotifications) {
            return reply(None, None, Some(IpcError::BadRequest));
        }
        match req.command() {
            IpcCommand::Notifications => {
                notifications_response(current_snapshot, Ok(local.notifications_off(client_sid)))
            }
            IpcCommand::SetNotifications => notifications_response(
                current_snapshot,
                req.notifications()
                    .ok_or(IpcError::BadRequest)
                    .and_then(|change| local.set_notifications(client_sid, change)),
            ),
            IpcCommand::History => history_response(
                current_snapshot,
                reports.history(client_sid),
                MAX_REPORT_MESSAGE,
            ),
            IpcCommand::ActionLog => {
                let mut log = journal.log();
                log.drain(..log.len().saturating_sub(MAX_LOG));
                full(None, None, None, Some(log), None)
            }
            IpcCommand::ExportHistory => {
                let offset = req.offset().unwrap_or(0) as usize;
                match local.export_page(client_sid, offset, HISTORY_BUDGET) {
                    Some(page) => export_response(current_snapshot, page, MAX_REPORT_MESSAGE),
                    // Пустой ответ: клиент не примет его за страницу и скажет «не удалось получить историю».
                    None => reply(None, None, None),
                }
            }
            IpcCommand::ForgetDevice => full(None, None, None, None, Some(local.forget_device())),
            IpcCommand::ThreatData => IpcResponse::new(
                SchemaVersion::V20,
                current_snapshot.to_owned(),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(reports.threat_data()),
                None,
                None,
            )
            .expect("снимок службы — валидный UUID"),
            IpcCommand::UpdateStatus => update_response(current_snapshot, reports.updates()),
            IpcCommand::ServiceStatus => reply(Some(ServiceState::Running), None, None),
            IpcCommand::LatestReport => report_response(
                current_snapshot,
                reports.latest_report(client_sid),
                MAX_REPORT_MESSAGE,
            ),
            // Ответ без отчёта: код состояния; сама проверка идёт в потоке службы, не здесь.
            IpcCommand::Rescan => {
                report_response(current_snapshot, reports.rescan(), MAX_REPORT_MESSAGE)
            }
            IpcCommand::CancelScan => {
                report_response(current_snapshot, reports.cancel_scan(), MAX_REPORT_MESSAGE)
            }
        }
    }
}

/// Ответ на `notifications` и `set_notifications`: что выключено либо код отказа.
fn notifications_response(
    snapshot: &str,
    result: Result<Vec<NotificationOff>, IpcError>,
) -> IpcResponse {
    let (off, error) = match result {
        Ok(off) => (Some(off), None),
        Err(e) => (None, Some(e)),
    };
    IpcResponse::new(
        SchemaVersion::V20,
        snapshot.to_owned(),
        None,
        None,
        None,
        None,
        error,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        off,
    )
    .expect("снимок службы — валидный UUID, категорий не больше предела схемы")
}

/// Ответ с отчётом целиком; не помещается в `limit` — урезаны `events` (находки, `checked_components` и
/// `incomplete_components`, `incomplete_reasons` не трогаются) и у отчёта выставлен `truncated`. Без событий всё ещё не
/// помещается — урезаны совпадения с уязвимостями, их число прибавлено к `omitted`. Молча не режем. И так не
/// помещается (по схеме невозможно) — отчёта в ответе нет, клиент отвергнет ответ как непоследовательный.
fn report_response(snapshot: &str, a: ReportAnswer, limit: usize) -> IpcResponse {
    let make = |report: Option<ScanReport>| {
        IpcResponse::new(
            SchemaVersion::V20,
            snapshot.to_owned(),
            None,
            Some(a.state),
            report,
            a.progress.map(|p| p.min(100)),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .expect("снимок службы — валидный UUID, прогресс не больше 100")
    };
    let Some(report) = &a.report else {
        return make(None);
    };
    let full = make(Some(report.clone()));
    if fits(&full, limit) {
        return full;
    }
    shrink(report, limit, |r| make(Some(r))).unwrap_or_else(|| make(None))
}

/// Ответ с отчётом, урезанным до `limit`: сначала события, потом совпадения с уязвимостями; `None` — не помещается и так.
fn shrink(
    report: &ScanReport,
    limit: usize,
    make: impl Fn(ScanReport) -> IpcResponse,
) -> Option<IpcResponse> {
    let mut keep = report.events().len();
    let mut matches = report.vulnerabilities().map_or(0, |v| v.items().len());
    while keep > 0 || matches > 0 {
        if keep > 0 {
            keep /= 2;
        } else {
            matches /= 2;
        }
        let cut = make(cut_report(report, keep, matches));
        if fits(&cut, limit) {
            return Some(cut);
        }
    }
    None
}

fn fits(r: &IpcResponse, limit: usize) -> bool {
    serde_json::to_vec(r).is_ok_and(|v| v.len() <= limit)
}

/// Состояние обновлений; `None` — ответ без результата, клиент его отвергнет (`update_status`).
fn update_response(snapshot: &str, status: Option<UpdateStatus>) -> IpcResponse {
    IpcResponse::new(
        SchemaVersion::V20,
        snapshot.to_owned(),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        status,
        None,
    )
    .expect("снимок службы — валидный UUID")
}

/// История целиком; не помещается в `limit` — остаются самые новые пункты и выставлен `truncated`.
fn history_response(snapshot: &str, h: History, limit: usize) -> IpcResponse {
    let mut keep = h.items().len();
    loop {
        let cut = History::new(
            h.items()[..keep].to_vec(),
            h.unread().to_vec(),
            h.truncated() || keep < h.items().len(),
            h.other_account_data(),
        )
        .expect("части проверенной истории проходят схему");
        let r = IpcResponse::new(
            SchemaVersion::V20,
            snapshot.to_owned(),
            None,
            None,
            None,
            None,
            None,
            Some(cut),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .expect("снимок службы — валидный UUID");
        if keep == 0 || fits(&r, limit) {
            return r;
        }
        keep /= 2;
    }
}

/// Страница выгрузки в пределах `limit`: не помещается — последние отчёты уходят на следующую страницу; один отчёт
/// не помещается — урезаются его события, затем совпадения с уязвимостями (как у `latest_report`, с `truncated`). Молча ничего не пропадает: клиент
/// видит `export_total` и сколько файлов просмотрено.
fn export_response(snapshot: &str, mut page: HistoryPage, limit: usize) -> IpcResponse {
    let total = page.total.min(MAX_HISTORY) as u32;
    let make = |reports: Vec<ScanReport>, next: Option<usize>| {
        IpcResponse::new(
            SchemaVersion::V20,
            snapshot.to_owned(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(reports),
            Some(total),
            next.filter(|n| (1..=MAX_HISTORY).contains(n))
                .map(|n| n as u32),
            None,
            None,
            None,
            None,
        )
        .expect("снимок службы — валидный UUID, страница в пределах схемы")
    };
    page.reports.truncate(MAX_HISTORY);
    loop {
        let resp = make(
            page.reports.iter().map(|r| r.1.clone()).collect(),
            page.next,
        );
        if fits(&resp, limit) {
            return resp;
        }
        let (i, r) = page
            .reports
            .pop()
            .expect("пустая страница помещается всегда");
        if !page.reports.is_empty() {
            page.next = Some(i);
            continue;
        }
        // Не помещается даже без событий и совпадений (по схеме невозможно) — файл пропущен, страница пустая.
        return shrink(&r, limit, |r| make(vec![r], page.next))
            .unwrap_or_else(|| make(vec![], page.next));
    }
}

/// Первые `keep` совпадений; остальные — в `omitted`.
fn cut_matches(v: &VulnerabilityCheck, keep: usize) -> VulnerabilityCheck {
    let keep = keep.min(v.items().len());
    let cut = v.items().len() - keep;
    VulnerabilityCheck::new(
        v.sources().to_vec(),
        v.items()[..keep].to_vec(),
        v.omitted().saturating_add(cut as u32),
    )
    .expect("части проверенного результата проходят схему")
}

/// Отчёт с первыми `keep` событиями (сначала те, на которые ссылаются находки, затем более серьёзные), первыми
/// `matches` совпадениями с уязвимостями и признаком `truncated`.
fn cut_report(r: &ScanReport, keep: usize, matches: usize) -> ScanReport {
    let referenced: HashSet<&str> = r.findings().iter().filter_map(|f| f.event_id()).collect();
    let rank = |s: Severity| match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    };
    let mut events: Vec<SecurityEvent> = r.events().to_vec();
    events.sort_by_key(|e| {
        (
            !referenced.contains(e.event_id()),
            std::cmp::Reverse(rank(e.severity())),
        )
    });
    events.truncate(keep);
    ScanReport::new(
        r.schema_version(),
        r.report_id().to_owned(),
        r.generated_at().to_owned(),
        r.score(),
        r.status(),
        events,
        r.checked_components().to_vec(),
        r.incomplete_components().to_vec(),
        r.incomplete_reasons().to_vec(),
        r.findings().to_vec(),
        r.infection_assessment(),
        r.vulnerabilities().map(|v| cut_matches(v, matches)),
        Some(true),
        r.defender_summary().cloned(),
        r.other_account_data(),
    )
    .expect("части проверенного отчёта проходят схему")
}

/// Имя состояния отчёта для UI (то же, что в JSON протокола). Список закрытый: новое состояние не скомпилируется,
/// пока его не назовут здесь и не покажут в десктопе (`apps/desktop/src/service.ts`).
pub fn state_code(s: ReportState) -> &'static str {
    match s {
        ReportState::NoReport => "no_report",
        ReportState::Report => "report",
        ReportState::ScanStarted => "scan_started",
        ReportState::ScanRunning => "scan_running",
        ReportState::TooOften => "too_often",
        ReportState::ScanCanceled => "scan_canceled",
        ReportState::ScanFailed => "scan_failed",
        ReportState::NotRunning => "not_running",
    }
}

/// Ответ на команду отчёта после разбора и проверки согласованности (клиент).
#[derive(Debug, Clone, PartialEq)]
pub struct ReportInfo {
    pub state: ReportState,
    /// Отчёт; урезан ли он — `report.truncated()`.
    pub report: Option<ScanReport>,
    pub progress: Option<u32>,
}

/// Ответ `IpcResponse` (уже разобранный `parse_ipc_response`: схема, `deny_unknown_fields`, `SafeText`, лимиты —
/// в том числе у вложенного отчёта) → `ReportInfo`; `None`, если ответ не про отчёт или противоречив: `report`
/// без отчёта, отчёт там, где его быть не может, прогресс не у идущей проверки. Клиент при `None` говорит «не удалось
/// получить отчёт» и ничего не показывает частично.
pub fn report_info(resp: &IpcResponse) -> Option<ReportInfo> {
    if resp.error().is_some()
        || resp.service_state().is_some()
        || resp.action_log().is_some()
        || resp.history().is_some()
        || resp.update_status().is_some()
        || resp.threat_data().is_some()
        || privacy_fields(resp)
    {
        return None;
    }
    let state = resp.report_state()?;
    let report = resp.report().cloned();
    let progress = resp.scan_progress();
    let report_ok = match state {
        ReportState::Report => report.is_some(),
        ReportState::ScanRunning | ReportState::ScanCanceled | ReportState::ScanFailed => true,
        _ => report.is_none(),
    };
    let progress_ok =
        progress.is_none() || matches!(state, ReportState::ScanStarted | ReportState::ScanRunning);
    (report_ok && progress_ok).then_some(ReportInfo {
        state,
        report,
        progress,
    })
}

/// Журнал из ответа `action_log` (клиент): только `action_log`, без прочего; иначе `None`.
pub fn action_log(resp: &IpcResponse) -> Option<Vec<ActionRecord>> {
    let alone = resp.error().is_none()
        && resp.service_state().is_none()
        && resp.report_state().is_none()
        && resp.report().is_none()
        && resp.scan_progress().is_none()
        && resp.history().is_none()
        && resp.threat_data().is_none()
        && resp.update_status().is_none()
        && !privacy_fields(resp);
    resp.action_log().filter(|_| alone).map(<[_]>::to_vec)
}

/// История из ответа `history` (клиент): только `history`, без прочего; иначе `None`.
pub fn history(resp: &IpcResponse) -> Option<History> {
    let alone = resp.error().is_none()
        && resp.service_state().is_none()
        && resp.report_state().is_none()
        && resp.report().is_none()
        && resp.scan_progress().is_none()
        && resp.action_log().is_none()
        && resp.threat_data().is_none()
        && resp.update_status().is_none()
        && !privacy_fields(resp);
    resp.history().filter(|_| alone).cloned()
}

/// Есть ли в ответе поля `export_history`, `forget_device` или уведомлений.
fn privacy_fields(r: &IpcResponse) -> bool {
    r.export_reports().is_some()
        || r.export_total().is_some()
        || r.export_next().is_some()
        || r.cloud_device().is_some()
        || r.notifications_off().is_some()
}

/// Ответ без полей отчёта, состояния, журнала, истории находок и отказа.
fn no_other_fields(r: &IpcResponse) -> bool {
    r.error().is_none()
        && r.history().is_none()
        && r.threat_data().is_none()
        && r.update_status().is_none()
        && r.service_state().is_none()
        && r.report_state().is_none()
        && r.report().is_none()
        && r.scan_progress().is_none()
        && r.action_log().is_none()
        && r.notifications_off().is_none()
}

/// Страница истории из ответа `export_history` (клиент).
#[derive(Debug, Clone, PartialEq)]
pub struct HistoryReply {
    pub reports: Vec<ScanReport>,
    pub total: u32,
    /// `offset` следующей страницы; `None` — страница последняя.
    pub next: Option<u32>,
}

/// Ответ `export_history` → страница; `None`, если ответ не про историю или противоречив (нет `export_reports` или
/// `export_total`, лишние поля, следующая страница не дальше этой).
pub fn history_reply(resp: &IpcResponse, offset: u32) -> Option<HistoryReply> {
    let ok = no_other_fields(resp)
        && resp.cloud_device().is_none()
        && resp.export_next().is_none_or(|n| n > offset);
    let (reports, total) = (resp.export_reports()?, resp.export_total()?);
    ok.then(|| HistoryReply {
        reports: reports.to_vec(),
        total,
        next: resp.export_next(),
    })
}

/// Ответ `forget_device` → итог; `None`, если ответ не про это или с лишними полями.
pub fn cloud_device(resp: &IpcResponse) -> Option<CloudDevice> {
    let alone = no_other_fields(resp)
        && resp.export_reports().is_none()
        && resp.export_total().is_none()
        && resp.export_next().is_none();
    resp.cloud_device().filter(|_| alone)
}

/// Что выключено, из ответа `notifications` или `set_notifications` (клиент); отказ — его код. `None` — ответ не про это
/// или противоречив.
pub fn notifications_off(resp: &IpcResponse) -> Option<Result<Vec<NotificationOff>, IpcError>> {
    let alone = resp.history().is_none()
        && resp.threat_data().is_none()
        && resp.update_status().is_none()
        && resp.service_state().is_none()
        && resp.report_state().is_none()
        && resp.report().is_none()
        && resp.scan_progress().is_none()
        && resp.action_log().is_none()
        && resp.export_reports().is_none()
        && resp.export_total().is_none()
        && resp.export_next().is_none()
        && resp.cloud_device().is_none();
    match (resp.notifications_off(), resp.error()) {
        (Some(off), None) if alone => Some(Ok(off.to_vec())),
        (None, Some(e)) if alone => Some(Err(e)),
        _ => None,
    }
}

/// Согласие из ответа `threat_data` (клиент): только `threat_data`, без прочего; иначе `None`.
pub fn threat_data(resp: &IpcResponse) -> Option<bool> {
    let alone = resp.error().is_none()
        && resp.service_state().is_none()
        && resp.report_state().is_none()
        && resp.report().is_none()
        && resp.scan_progress().is_none()
        && resp.action_log().is_none()
        && resp.history().is_none()
        && resp.update_status().is_none()
        && !privacy_fields(resp);
    resp.threat_data().filter(|_| alone)
}

/// Состояние обновлений из ответа (клиент): только `update_status`, без прочего и непротиворечивое (версия — ровно при
/// `available`, а `available` и `up_to_date` — только при разрешённой проверке); иначе `None`.
pub fn update_status(resp: &IpcResponse) -> Option<UpdateStatus> {
    let alone = resp.error().is_none()
        && resp.service_state().is_none()
        && resp.report_state().is_none()
        && resp.report().is_none()
        && resp.scan_progress().is_none()
        && resp.history().is_none()
        && resp.action_log().is_none()
        && resp.threat_data().is_none()
        && !privacy_fields(resp);
    let fits = |u: &&UpdateStatus| {
        u.version().is_some() == (u.result() == UpdateResult::Available)
            && (u.checks() == UpdateChecks::On || u.result() == UpdateResult::Unconfirmed)
    };
    resp.update_status().filter(|_| alone).filter(fits).cloned()
}

/// Сравнение токенов без раннего выхода по первому различию.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

fn invalid(e: Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// Случайный UUID v4 (нижний регистр) — идентификатор снимка состояния.
pub fn new_uuid() -> io::Result<String> {
    let mut b = [0u8; 16];
    random(&mut b)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

#[cfg(windows)]
/// Криптостойкие случайные байты ОС (BCryptGenRandom; вне Windows — /dev/urandom для тестов).
pub fn random(buf: &mut [u8]) -> io::Result<()> {
    use windows_sys::Win32::Security::Cryptography::{
        BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    };
    let st = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if st == 0 {
        Ok(())
    } else {
        Err(io::Error::other("BCryptGenRandom"))
    }
}

// ponytail: не-Windows — только для тестов протокола в Linux-джобе CI; продукт работает на Windows.
#[cfg(not(windows))]
/// Криптостойкие случайные байты ОС (BCryptGenRandom; вне Windows — /dev/urandom для тестов).
pub fn random(buf: &mut [u8]) -> io::Result<()> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")?.read_exact(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_shared_types::{parse_ipc_response, IpcRequest};
    use guardian_shared_types::{
        HistoryItem, NotificationCategory, NotificationChoice, RealtimeState,
    };

    fn snap() -> String {
        new_uuid().unwrap()
    }

    fn request(token: &str, snapshot: &str, command: &str) -> Vec<u8> {
        format!(r#"{{"schema_version":"2.0","token":"{token}","snapshot_id":"{snapshot}","command":"{command}"}}"#)
            .into_bytes()
    }

    fn valid(hello: &IpcHello) -> Vec<u8> {
        let r = IpcRequest::new(
            SchemaVersion::V20,
            hello.token().into(),
            hello.snapshot_id().into(),
            IpcCommand::ServiceStatus,
            None,
            None,
        )
        .unwrap();
        serde_json::to_vec(&r).unwrap()
    }

    #[test]
    fn uuid_and_token_are_well_formed_and_random() {
        let (a, b) = (snap(), snap());
        assert_ne!(a, b);
        let (_, h1) = Session::new(&a).unwrap();
        let (_, h2) = Session::new(&a).unwrap();
        assert_ne!(h1.token(), h2.token());
        assert_eq!(h1.snapshot_id(), a);
    }

    #[test]
    fn valid_request_is_answered() {
        let s = snap();
        let (session, hello) = Session::new(&s).unwrap();
        let r = session.answer(&valid(&hello), &s, &NoReports);
        assert_eq!(r.service_state(), Some(ServiceState::Running));
        assert_eq!(r.error(), None);
        assert_eq!(r.snapshot_id(), s);
        // Ответ сериализуется и проходит разбор клиента.
        assert_eq!(
            parse_ipc_response(&serde_json::to_string(&r).unwrap()).unwrap(),
            r
        );
    }

    #[test]
    fn report_commands_say_no_report_not_ok() {
        let s = snap();
        for c in [
            IpcCommand::LatestReport,
            IpcCommand::Rescan,
            IpcCommand::CancelScan,
        ] {
            let (session, hello) = Session::new(&s).unwrap();
            let req = IpcRequest::new(
                SchemaVersion::V20,
                hello.token().into(),
                hello.snapshot_id().into(),
                c,
                None,
                None,
            )
            .unwrap();
            let r = session.answer(&serde_json::to_vec(&req).unwrap(), &s, &NoReports);
            assert_eq!(r.report_state(), Some(ReportState::NoReport));
            assert_eq!(r.service_state(), None);
            assert_eq!(r.error(), None);
        }
    }

    #[test]
    fn replay_from_another_connection_is_rejected() {
        let s = snap();
        let (first, hello1) = Session::new(&s).unwrap();
        let captured = valid(&hello1);
        assert_eq!(first.answer(&captured, &s, &NoReports).error(), None);
        let (second, _) = Session::new(&s).unwrap();
        assert_eq!(
            second.answer(&captured, &s, &NoReports).error(),
            Some(IpcError::BadToken)
        );
    }

    #[test]
    fn forged_or_expired_token_is_rejected() {
        let s = snap();
        let (session, hello) = Session::new(&s).unwrap();
        let mut t = hello.token().to_owned();
        t.replace_range(..1, if t.starts_with('0') { "1" } else { "0" });
        assert_eq!(
            session
                .answer(&request(&t, &s, "service_status"), &s, &NoReports)
                .error(),
            Some(IpcError::BadToken)
        );

        let (mut session, hello) = Session::new(&s).unwrap();
        session.issued -= TOKEN_TTL + Duration::from_secs(1);
        assert_eq!(
            session.answer(&valid(&hello), &s, &NoReports).error(),
            Some(IpcError::BadToken)
        );
    }

    #[test]
    fn stale_or_foreign_snapshot_is_rejected() {
        let (s, other) = (snap(), snap());
        let (session, hello) = Session::new(&s).unwrap();
        // Состояние изменилось после IpcHello.
        let r = session.answer(&valid(&hello), &other, &NoReports);
        assert_eq!(r.error(), Some(IpcError::StaleSnapshot));
        assert_eq!(r.snapshot_id(), other);
        // Клиент подставил чужой снимок.
        let (session, hello) = Session::new(&s).unwrap();
        let r = session.answer(
            &request(hello.token(), &other, "service_status"),
            &s,
            &NoReports,
        );
        assert_eq!(r.error(), Some(IpcError::StaleSnapshot));
    }

    #[test]
    fn malformed_messages_are_rejected_without_quoting_input() {
        let s = snap();
        let tok = "0123456789abcdef0123456789abcdef";
        let cases: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"\xff\xfe SECRET".to_vec(),
            b"SECRET not json".to_vec(),
            request(tok, &s, "run_shell; SECRET"),
            format!(r#"{{"schema_version":"2.0","token":"{tok}","snapshot_id":"{s}","command":"service_status","args":"SECRET"}}"#).into_bytes(),
            format!(r#"{{"schema_version":"3.0","token":"{tok}","snapshot_id":"{s}","command":"service_status"}}"#).into_bytes(),
            format!(r#"{{"token":"{tok}","snapshot_id":"{s}","command":"service_status"}}"#).into_bytes(),
            vec![b' '; MAX_MESSAGE + 1],
        ];
        for c in cases {
            let (session, _) = Session::new(&s).unwrap();
            let r = session.answer(&c, &s, &NoReports);
            assert_eq!(r.error(), Some(IpcError::BadRequest));
            assert_eq!(r.service_state(), None);
            assert!(!serde_json::to_string(&r).unwrap().contains("SECRET"));
        }
    }

    #[test]
    fn token_compare_is_exact() {
        assert!(same("abc", "abc"));
        assert!(!same("abc", "abd"));
        assert!(!same("abc", "abcd"));
    }

    // ---- ответы с отчётом: лимит, урезание, согласованность

    const BIG: &str = "\u{1D49C}"; // 4 байта в UTF-8, SafeText допускает

    fn event_json(i: usize, name: &str) -> serde_json::Value {
        serde_json::json!({
            "schema_version": "2.0",
            "event_id": format!("00000000-0000-4000-8000-{i:012}"),
            "occurred_at": "2026-12-20T10:00:00Z",
            "kind": "unusual_connection",
            "component": "network",
            "severity": "high",
            "subject": {"name": name},
            "anonymized": true
        })
    }

    fn report_from(events: Vec<serde_json::Value>, findings: Vec<serde_json::Value>) -> ScanReport {
        let v = serde_json::json!({
            "schema_version": "2.0",
            "report_id": "22222222-2222-4222-8222-222222222222",
            "generated_at": "2026-12-20T10:05:00Z",
            "score": 70,
            "status": "attention",
            "events": events,
            "checked_components": ["defender"],
            "incomplete_components": ["program"],
            "incomplete_reasons": [{"component":"program","reason":"source_unread"}],
            "findings": findings,
            "infection_assessment": "not_assessed"
        });
        guardian_shared_types::parse_scan_report(&v.to_string()).unwrap()
    }

    fn answer_with(state: ReportState, report: Option<ScanReport>) -> ReportAnswer {
        ReportAnswer {
            state,
            report,
            progress: None,
        }
    }

    fn vulnerabilities_json(n: usize, name: &str) -> serde_json::Value {
        let items: Vec<_> = (0..n)
            .map(|i| {
                serde_json::json!({
                    "program": name,
                    "version": "1.0",
                    "cve": format!("CVE-2026-{:07}", i + 1_000_000),
                    "source": "nvd",
                    "as_of": "2026-12-20T10:00:00Z",
                    "confidence": "medium",
                    "known_exploited": false
                })
            })
            .collect();
        serde_json::json!({"sources": [], "items": items, "omitted": 3})
    }

    /// T-0155: события кончились, а ответ всё ещё не помещается — урезаны совпадения, их число — в `omitted`.
    #[test]
    fn oversized_vulnerability_list_is_cut_and_counted() {
        let mut v = serde_json::to_value(report_from(vec![event_json(1, "x")], vec![])).unwrap();
        v["vulnerabilities"] = vulnerabilities_json(200, &BIG.repeat(100));
        let report = guardian_shared_types::parse_scan_report(&v.to_string()).unwrap();
        let limit = 40_000;
        let r = report_response(
            &snap(),
            answer_with(ReportState::Report, Some(report.clone())),
            limit,
        );
        assert!(serde_json::to_vec(&r).unwrap().len() <= limit);
        let got = r.report().expect("отчёт есть");
        let v = got.vulnerabilities().unwrap();
        assert!(!v.items().is_empty() && v.items().len() < 200);
        assert_eq!(v.items().len() + v.omitted() as usize, 203);
        assert_eq!(got.truncated(), Some(true));
        // Выгрузка истории (T-0044) режет так же, а не пропускает отчёт.
        let page = HistoryPage {
            reports: vec![(0, report)],
            total: 1,
            next: None,
        };
        let r = export_response(&snap(), page, limit);
        assert!(serde_json::to_vec(&r).unwrap().len() <= limit);
        let page = history_reply(&r, 0).unwrap();
        let v = page.reports[0].vulnerabilities().unwrap();
        assert!(!v.items().is_empty() && v.items().len() < 200);
        assert_eq!(v.items().len() + v.omitted() as usize, 203);
    }

    #[test]
    fn threat_data_consent_is_answered_alone() {
        struct On;
        impl ReportBackend for On {
            fn latest_report(&self, _: &str) -> ReportAnswer {
                unreachable!()
            }
            fn rescan(&self) -> ReportAnswer {
                unreachable!()
            }
            fn cancel_scan(&self) -> ReportAnswer {
                unreachable!()
            }
            fn threat_data(&self) -> bool {
                true
            }
        }
        for (backend, expected) in [(&On as &dyn ReportBackend, true), (&NoReports, false)] {
            let s = snap();
            let (session, hello) = Session::new(&s).unwrap();
            let r = session.answer(&request(hello.token(), &s, "threat_data"), &s, backend);
            assert_eq!(threat_data(&r), Some(expected));
            assert!(report_info(&r).is_none() && history(&r).is_none() && action_log(&r).is_none());
        }
        // Ответ на другую команду согласием не считается.
        let s = snap();
        let (session, hello) = Session::new(&s).unwrap();
        let other = session.answer(&valid(&hello), &s, &On);
        assert_eq!(threat_data(&other), None);
    }

    /// Самый большой `ScanReport` по схеме (200 совпадений с уязвимостями, 1000 событий с полями максимальной длины из 4-байтовых символов,
    /// 1000 находок, самые длинные метки времени) помещается в `MAX_REPORT_MESSAGE` с запасом в четверть.
    /// Предельный размер — около 5 МБ; общий `MAX_MESSAGE` не менялся.
    #[test]
    fn worst_case_report_fits_with_margin() {
        let ts = format!("2026-12-20T10:00:00.{}Z", "9".repeat(19));
        assert_eq!(ts.chars().count(), 40);
        let events: Vec<_> = (0..1000)
            .map(|i| {
                serde_json::json!({
                    "schema_version": "2.0",
                    "event_id": format!("00000000-0000-4000-8000-{i:012}"),
                    "occurred_at": ts,
                    "kind": "unusual_connection",
                    "component": "windows_update",
                    "severity": "critical",
                    "subject": {
                        "name": BIG.repeat(256),
                        "publisher": BIG.repeat(256),
                        "path": format!("C:\\{}", BIG.repeat(508)),
                    },
                    "anonymized": true
                })
            })
            .collect();
        let findings: Vec<_> = (0..1000)
            .map(|i| {
                serde_json::json!({
                    "rule_id": BIG.repeat(16),
                    "severity": "critical",
                    "component": "windows_update",
                    "event_id": format!("00000000-0000-4000-8000-{i:012}"),
                    "subject_label": "unsigned_unusual_outbound",
                    "points": 100
                })
            })
            .collect();
        let doc = serde_json::json!({
            "schema_version": "2.0",
            "report_id": "22222222-2222-4222-8222-222222222222",
            "generated_at": ts,
            "score": 0,
            "status": "risk",
            "events": events,
            "checked_components": ["defender","firewall","smartscreen","windows_update","autostart","program","process","network"],
            "incomplete_components": ["defender","firewall","smartscreen","windows_update","autostart","program","process","network"],
            "incomplete_reasons": [{"component":"defender","reason":"source_unread"},{"component":"firewall","reason":"source_unread"},{"component":"smartscreen","reason":"source_unread"},{"component":"windows_update","reason":"source_unread"},{"component":"autostart","reason":"source_unread"},{"component":"program","reason":"source_unread"},{"component":"process","reason":"source_unread"},{"component":"network","reason":"source_unread"}],
            "findings": findings,
            "infection_assessment": "indicators_found"
        });
        let mut doc = doc;
        doc["vulnerabilities"] = vulnerabilities_json(200, &BIG.repeat(256));
        let text = serde_json::json!({
            "schema_version": "2.0",
            "snapshot_id": "11111111-1111-4111-8111-111111111111",
            "report_state": "report",
            "report": doc,
            "scan_progress": 100
        })
        .to_string();
        let resp =
            guardian_shared_types::parse_ipc_response(&text).expect("максимум допустим схемой");
        let n = serde_json::to_vec(&resp).unwrap().len();
        assert!(n + n / 4 <= MAX_REPORT_MESSAGE, "максимум {n} байт");
        assert!(
            n > MAX_MESSAGE * 100,
            "тест строит реально большой отчёт: {n}"
        );
    }

    #[test]
    fn small_report_is_sent_whole() {
        let r = report_from(vec![event_json(1, "a")], vec![]);
        let resp = report_response(
            "11111111-1111-4111-8111-111111111111",
            answer_with(ReportState::Report, Some(r.clone())),
            MAX_REPORT_MESSAGE,
        );
        assert_eq!(resp.report(), Some(&r));
        let info = report_info(&resp).unwrap();
        assert_eq!(info.report.as_ref().unwrap().truncated(), None);
        assert_eq!(info.report, Some(r));
    }

    #[test]
    fn oversized_report_loses_events_not_findings_and_says_so() {
        let events: Vec<_> = (0..40).map(|i| event_json(i, &"я".repeat(200))).collect();
        // Находка ссылается на последнее событие: при урезании оно остаётся первым.
        let finding = serde_json::json!({
            "rule_id": "NET-001", "severity": "high", "component": "network",
            "event_id": "00000000-0000-4000-8000-000000000039", "points": 0
        });
        let r = report_from(events, vec![finding]);
        let full = serde_json::to_vec(&r).unwrap().len();
        let resp = report_response(
            "11111111-1111-4111-8111-111111111111",
            answer_with(ReportState::Report, Some(r.clone())),
            full / 2,
        );
        let cut = resp.report().expect("отчёт на месте");
        assert_eq!(cut.truncated(), Some(true));
        assert!(cut.events().len() < 40 && !cut.events().is_empty());
        assert_eq!(
            cut.events()[0].event_id(),
            "00000000-0000-4000-8000-000000000039"
        );
        assert_eq!(cut.findings(), r.findings());
        assert_eq!(cut.checked_components(), r.checked_components());
        assert_eq!(cut.incomplete_components(), r.incomplete_components());
        assert_eq!(cut.report_id(), r.report_id());
        assert!(serde_json::to_vec(&resp).unwrap().len() <= full / 2);
        // Урезанный отчёт клиент видит как урезанный, а не как полный.
        assert_eq!(
            report_info(&resp).unwrap().report.unwrap().truncated(),
            Some(true)
        );
    }

    /// T-0137: сводка Defender необязательна — отчёт без неё (старый) и с ней проходят разбор ответа и `report_info`;
    /// урезание по размеру сообщения сводку не теряет.
    #[test]
    fn defender_summary_is_optional_and_survives_truncation() {
        let resp = |report: serde_json::Value| {
            let text = serde_json::json!({
                "schema_version": "2.0",
                "snapshot_id": "11111111-1111-4111-8111-111111111111",
                "report_state": "report",
                "report": report
            })
            .to_string();
            report_info(&guardian_shared_types::parse_ipc_response(&text).unwrap()).unwrap()
        };
        let old = serde_json::to_value(report_from(vec![event_json(1, "a")], vec![])).unwrap();
        assert!(old.get("defender_summary").is_none());
        assert_eq!(resp(old.clone()).report.unwrap().defender_summary(), None);

        let mut new = old;
        new["defender_summary"] = serde_json::json!({"realtime": "on", "signature_age_days": 1});
        let r = resp(new).report.unwrap();
        let s = r.defender_summary().expect("сводка на месте");
        assert_eq!(
            (s.realtime(), s.signature_age_days()),
            (RealtimeState::On, Some(1))
        );

        let mut big = serde_json::to_value(report_from(
            (0..40).map(|i| event_json(i, &"я".repeat(200))).collect(),
            vec![],
        ))
        .unwrap();
        big["defender_summary"] = serde_json::json!({"realtime": "unknown"});
        let big = guardian_shared_types::parse_scan_report(&big.to_string()).unwrap();
        let full = serde_json::to_vec(&big).unwrap().len();
        let out = report_response(
            "11111111-1111-4111-8111-111111111111",
            answer_with(ReportState::Report, Some(big.clone())),
            full / 2,
        );
        let cut = out.report().unwrap();
        assert_eq!(cut.truncated(), Some(true));
        assert_eq!(cut.defender_summary(), big.defender_summary());
    }

    #[test]
    fn report_that_cannot_fit_even_without_events_is_not_sent() {
        let r = report_from(vec![event_json(1, "a")], vec![]);
        let resp = report_response(
            "11111111-1111-4111-8111-111111111111",
            answer_with(ReportState::Report, Some(r)),
            10,
        );
        assert!(resp.report().is_none());
        // Состояние `report` без отчёта клиент отвергает.
        assert!(report_info(&resp).is_none());
    }

    /// T-0116: по IPC состояние обновлений только читается. Команд «разрешить», «запретить» и «установить» нет: до службы они
    /// не доходят, кто бы их ни прислал. Противоречивый ответ клиент отвергает.
    #[test]
    fn update_checks_cannot_be_changed_over_ipc() {
        struct Backend(std::sync::atomic::AtomicUsize);
        impl ReportBackend for Backend {
            fn latest_report(&self, client_sid: &str) -> ReportAnswer {
                NoReports.latest_report(client_sid)
            }
            fn rescan(&self) -> ReportAnswer {
                unreachable!()
            }
            fn cancel_scan(&self) -> ReportAnswer {
                unreachable!()
            }
            fn updates(&self) -> Option<UpdateStatus> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                UpdateStatus::new(UpdateChecks::On, UpdateResult::UpToDate, None, None).ok()
            }
        }
        let (b, s) = (Backend(Default::default()), snap());
        let ask = |command: &str, b: &dyn ReportBackend| {
            let (session, hello) = Session::new(&s).unwrap();
            session.answer(&request(hello.token(), &s, command), &s, b)
        };
        let r = ask("update_status", &b);
        assert_eq!(update_status(&r).unwrap().checks(), UpdateChecks::On);
        assert!(report_info(&r).is_none() && action_log(&r).is_none() && history(&r).is_none());
        for c in ["update_checks_on", "update_checks_off", "update_install"] {
            let r = ask(c, &b);
            assert_eq!(r.error(), Some(IpcError::BadRequest), "{c}");
            assert!(update_status(&r).is_none(), "{c}");
        }
        assert_eq!(b.0.into_inner(), 1, "до службы дошёл только вопрос");
        assert!(update_status(&ask("update_status", &NoReports)).is_none());
        use {UpdateChecks as C, UpdateResult as R};
        for (c, r, v, good) in [
            (C::On, R::Available, Some("0.3.1"), true),
            (C::Off, R::Unconfirmed, None, true),
            (C::On, R::Available, None, false),
            (C::On, R::UpToDate, Some("0.3.1"), false),
            (C::Off, R::Available, Some("0.3.1"), false),
            (C::Off, R::UpToDate, None, false),
        ] {
            let u = UpdateStatus::new(c, r, v.map(str::to_owned), None).unwrap();
            let got = update_status(&update_response(&s, Some(u)));
            assert_eq!(got.is_some(), good, "{c:?} {r:?} {v:?}");
        }
    }

    #[test]
    fn report_info_rejects_inconsistent_answers() {
        let snap = "11111111-1111-4111-8111-111111111111";
        let r = report_from(vec![], vec![]);
        let mk = |state, report: Option<ScanReport>, progress| {
            IpcResponse::new(
                SchemaVersion::V20,
                snap.into(),
                None,
                Some(state),
                report,
                progress,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap()
        };
        let ok = |state, report: Option<&ScanReport>, progress| {
            report_info(&mk(state, report.cloned(), progress)).is_some()
        };
        // Согласованные.
        assert!(ok(ReportState::Report, Some(&r), None));
        assert!(ok(ReportState::ScanRunning, Some(&r), Some(40)));
        assert!(ok(ReportState::ScanRunning, None, Some(40)));
        assert!(ok(ReportState::ScanCanceled, Some(&r), None));
        assert!(ok(ReportState::ScanFailed, None, None));
        assert!(ok(ReportState::TooOften, None, None));
        // Противоречивые: «report» без отчёта; отчёт при no_report/scan_started/too_often; прогресс вне идущей
        // проверки.
        assert!(!ok(ReportState::Report, None, None));
        assert!(!ok(ReportState::NoReport, Some(&r), None));
        assert!(!ok(ReportState::ScanStarted, Some(&r), None));
        assert!(!ok(ReportState::TooOften, Some(&r), None));
        assert!(!ok(ReportState::Report, Some(&r), Some(5)));
        assert!(!ok(ReportState::NoReport, None, Some(5)));
        // Ответ не про отчёт.
        let status = IpcResponse::new(
            SchemaVersion::V20,
            snap.into(),
            Some(ServiceState::Running),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(report_info(&status).is_none());
        let action = IpcResponse::new(
            SchemaVersion::V20,
            snap.into(),
            None,
            Some(ReportState::Report),
            Some(r.clone()),
            None,
            None,
            None,
            Some(vec![]),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(report_info(&action).is_none());
        let refused = IpcResponse::new(
            SchemaVersion::V20,
            snap.into(),
            None,
            None,
            None,
            None,
            Some(IpcError::BadToken),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(report_info(&refused).is_none());
    }

    /// Бэкенд отвечает на каждую команду своим кодом: `answer` не путает команды.
    struct Fixed;
    impl ReportBackend for Fixed {
        fn latest_report(&self, _: &str) -> ReportAnswer {
            ReportAnswer::state(ReportState::ScanFailed)
        }
        fn rescan(&self) -> ReportAnswer {
            ReportAnswer::state(ReportState::TooOften)
        }
        fn cancel_scan(&self) -> ReportAnswer {
            ReportAnswer::state(ReportState::NotRunning)
        }
    }

    #[test]
    fn each_report_command_reaches_its_backend_method() {
        let s = snap();
        for (c, want) in [
            (IpcCommand::LatestReport, ReportState::ScanFailed),
            (IpcCommand::Rescan, ReportState::TooOften),
            (IpcCommand::CancelScan, ReportState::NotRunning),
        ] {
            let (session, hello) = Session::new(&s).unwrap();
            let req = IpcRequest::new(
                SchemaVersion::V20,
                hello.token().into(),
                hello.snapshot_id().into(),
                c,
                None,
                None,
            )
            .unwrap();
            let r = session.answer(&serde_json::to_vec(&req).unwrap(), &s, &Fixed);
            assert_eq!(r.report_state(), Some(want));
            assert_eq!(r.error(), None);
        }
    }

    /// Команда `history`: ответ только с историей; не поместилась — остаются самые новые и `truncated`.
    #[test]
    fn history_is_answered_alone_and_cut_to_the_limit() {
        let r = ask(&NoJournal, r#""command":"history""#);
        assert!(history(&r).is_some_and(|h| h.items().is_empty() && !h.truncated()));
        assert!(report_info(&r).is_none() && action_log(&r).is_none());

        let item = |n: u32| {
            let f = serde_json::from_str(&format!(
                r#"{{"rule_id":"R{n}","severity":"low","points":0}}"#
            ))
            .unwrap();
            let at = "2026-12-24T10:00:00Z".to_string();
            HistoryItem::new(f, None, at.clone(), at, None).unwrap()
        };
        let h = History::new((0..8).map(item).collect(), vec![], false, Some(true)).unwrap();
        let cut = history_response(&snap(), h.clone(), 600);
        let got = history(&cut).unwrap();
        assert!(got.truncated() && !got.items().is_empty() && got.items().len() < 8);
        assert_eq!(got.items()[0], h.items()[0]);
        let full = history_response(&snap(), h.clone(), MAX_REPORT_MESSAGE);
        assert_eq!(history(&full), Some(h));
    }

    /// Журнал худшего размера: самые длинные значения перечислений и метка времени длиной 40.
    struct Long;
    impl ActionJournal for Long {
        fn log(&self) -> Vec<ActionRecord> {
            (0..MAX_LOG + 5)
                .map(|i| {
                    ActionRecord::new(
                        guardian_shared_types::RecordedAction::UpdateDefenderSignatures,
                        guardian_shared_types::ActionTarget::NotifyWindowsUpdate,
                        format!("2026-12-24T10:00:{:02}.{:019}Z", i % 60, i),
                        ActionOutcome::ManagedByPolicy,
                    )
                    .unwrap()
                })
                .collect()
        }
    }

    fn ask(journal: &dyn ActionJournal, body: &str) -> IpcResponse {
        let s = snap();
        let (session, hello) = Session::new(&s).unwrap();
        let req = format!(
            r#"{{"schema_version":"2.0","token":"{}","snapshot_id":"{}",{body}}}"#,
            hello.token(),
            hello.snapshot_id()
        );
        session.answer_with(req.as_bytes(), &s, "", &NoReports, journal, &NoLocalData)
    }

    fn ask_local(local: &dyn LocalData, body: &str) -> IpcResponse {
        let s = snap();
        let (session, hello) = Session::new(&s).unwrap();
        let req = format!(
            r#"{{"schema_version":"2.0","token":"{}","snapshot_id":"{}",{body}}}"#,
            hello.token(),
            hello.snapshot_id()
        );
        let r = session.answer_with(req.as_bytes(), &s, "", &NoReports, &NoJournal, local);
        // Каждый ответ проходит разбор клиента.
        assert_eq!(
            parse_ipc_response(&serde_json::to_string(&r).unwrap()).unwrap(),
            r
        );
        r
    }

    /// История из `n` отчётов по `events` событий; каждый третий файл «не разобрался». Бюджет — в отчётах.
    struct Files {
        n: usize,
        events: usize,
        per_page: usize,
        forget: CloudDevice,
    }
    impl LocalData for Files {
        fn export_page(&self, _: &str, offset: usize, _budget: usize) -> Option<HistoryPage> {
            let end = (offset + self.per_page).min(self.n);
            Some(HistoryPage {
                reports: (offset..end)
                    .filter(|i| i % 3 != 2)
                    .map(|i| {
                        let ev = (0..self.events)
                            .map(|k| event_json(k, &"x".repeat(200)))
                            .collect();
                        (i, report_from(ev, vec![]))
                    })
                    .collect(),
                total: self.n,
                next: (end < self.n).then_some(end),
            })
        }
        fn forget_device(&self) -> CloudDevice {
            self.forget
        }
    }

    #[test]
    fn offset_is_accepted_only_with_export_history() {
        let h = Files {
            n: 0,
            events: 0,
            per_page: 1,
            forget: CloudDevice::None,
        };
        for c in [
            "service_status",
            "latest_report",
            "rescan",
            "cancel_scan",
            "action_log",
            "forget_device",
        ] {
            let r = ask_local(&h, &format!(r#""command":"{c}","offset":1"#));
            assert_eq!(r.error(), Some(IpcError::BadRequest), "{c}");
        }
        for body in [
            r#""command":"export_history","offset":"C:\x""#,
            r#""command":"export_history","offset":-1"#,
        ] {
            assert_eq!(
                ask_local(&h, body).error(),
                Some(IpcError::BadRequest),
                "{body}"
            );
        }
    }

    /// Служба с одной настройкой: помнит, чей SID и что просили.
    #[derive(Default)]
    struct Switch {
        asked: std::sync::Mutex<Vec<(String, Option<NotificationChange>)>>,
        refuse: Option<IpcError>,
    }
    impl LocalData for Switch {
        fn export_page(&self, _: &str, _: usize, _: usize) -> Option<HistoryPage> {
            None
        }
        fn forget_device(&self) -> CloudDevice {
            CloudDevice::None
        }
        fn notifications_off(&self, sid: &str) -> Vec<NotificationOff> {
            self.asked.lock().unwrap().push((sid.into(), None));
            vec![off_entry()]
        }
        fn set_notifications(
            &self,
            sid: &str,
            change: &NotificationChange,
        ) -> Result<Vec<NotificationOff>, IpcError> {
            let mut asked = self.asked.lock().unwrap();
            asked.push((sid.into(), Some(change.clone())));
            self.refuse.map_or(Ok(vec![off_entry()]), Err)
        }
    }
    fn off_entry() -> NotificationOff {
        NotificationOff::new(
            NotificationCategory::Defender,
            "2027-01-02T10:00:00Z".into(),
        )
        .unwrap()
    }

    /// T-0196: настройку меняет одна команда со своим объектом; всё лишнее, в том числе SID, — отказ до службы.
    #[test]
    fn only_set_notifications_changes_them_and_takes_no_account() {
        let change = r#""notifications":{"category":"all","enabled":false}"#;
        for body in [
            r#""command":"set_notifications""#.to_owned(),
            r#""command":"set_notifications","notifications":{"category":"all"}"#.into(),
            r#""command":"set_notifications","notifications":{"category":"network","enabled":false}"#.into(),
            r#""command":"set_notifications","notifications":{"category":"all","enabled":false,"sid":"S-1-5-21-1-2-3-1001"}"#.into(),
            format!(r#""command":"set_notifications",{change},"sid":"S-1-5-21-1-2-3-1001""#),
            format!(r#""command":"set_notifications",{change},"offset":1"#),
            format!(r#""command":"notifications",{change}"#),
            format!(r#""command":"service_status",{change}"#),
            format!(r#""command":"rescan",{change}"#),
        ] {
            let s = Switch::default();
            assert_eq!(ask_local(&s, &body).error(), Some(IpcError::BadRequest), "{body}");
            assert!(s.asked.lock().unwrap().is_empty(), "{body}");
        }
        let s = Switch::default();
        let r = ask_local(&s, &format!(r#""command":"set_notifications",{change}"#));
        assert_eq!(notifications_off(&r), Some(Ok(vec![off_entry()])));
        let r = ask_local(&s, r#""command":"notifications""#);
        assert_eq!(notifications_off(&r), Some(Ok(vec![off_entry()])));
        assert!(
            report_info(&r).is_none() && action_log(&r).is_none() && cloud_device(&r).is_none()
        );
        let want = NotificationChange::new(NotificationChoice::All, false).unwrap();
        let asked = s.asked.lock().unwrap().clone();
        assert_eq!(asked, [(String::new(), Some(want)), (String::new(), None)]);
        for e in [IpcError::NotSaved, IpcError::TooOften] {
            let s = Switch {
                refuse: Some(e),
                ..Switch::default()
            };
            let r = ask_local(&s, &format!(r#""command":"set_notifications",{change}"#));
            assert_eq!(notifications_off(&r), Some(Err(e)));
        }
    }

    /// T-0196: команд, которые удаляют или меняют записи журнала, нет. Новая команда не скомпилируется, пока её не
    /// отнесут к одной из двух ветвей.
    #[test]
    fn no_command_deletes_or_edits_the_journal() {
        let _appends_a_record = |command: IpcCommand| match command {
            // Только дописывает запись о самой себе.
            IpcCommand::SetNotifications => true,
            IpcCommand::ServiceStatus
            | IpcCommand::LatestReport
            | IpcCommand::Rescan
            | IpcCommand::CancelScan
            | IpcCommand::ActionLog
            | IpcCommand::History
            | IpcCommand::ExportHistory
            | IpcCommand::ForgetDevice
            | IpcCommand::ThreatData
            | IpcCommand::UpdateStatus
            | IpcCommand::Notifications => false,
        };
        for name in [
            "clear_log",
            "delete_record",
            "edit_record",
            "clear_history",
            "clear_action_log",
        ] {
            let r = ask(&Long, &format!(r#""command":"{name}""#));
            assert_eq!(r.error(), Some(IpcError::BadRequest), "{name}");
        }
    }

    #[test]
    fn export_history_pages_cover_all_files_and_say_what_was_skipped() {
        let h = Files {
            n: 7,
            events: 3,
            per_page: 3,
            forget: CloudDevice::None,
        };
        let (mut offset, mut got, mut pages) = (0u32, 0, 0);
        loop {
            let r = ask_local(
                &h,
                &format!(r#""command":"export_history","offset":{offset}"#),
            );
            let page = history_reply(&r, offset).expect("страница истории");
            assert!(
                report_info(&r).is_none() && action_log(&r).is_none() && cloud_device(&r).is_none()
            );
            assert_eq!(page.total, 7);
            got += page.reports.len();
            pages += 1;
            match page.next {
                Some(n) => offset = n,
                None => break,
            }
        }
        // 7 файлов: номера 2 и 5 не разобрались — их нет, но номера страниц идут по файлам, а не по отчётам.
        assert_eq!((got, pages), (5, 3));
        // Без offset — первая страница.
        assert_eq!(
            history_reply(&ask_local(&h, r#""command":"export_history""#), 0)
                .unwrap()
                .next,
            Some(3)
        );
    }

    #[test]
    fn export_history_page_fits_message_limit() {
        // Отчёты по ~1000 событий: в бюджет MAX_REPORT_MESSAGE страница из 100 не помещается — хвост уходит дальше.
        let h = Files {
            n: 100,
            events: 1000,
            per_page: 100,
            forget: CloudDevice::None,
        };
        let r = ask_local(&h, r#""command":"export_history""#);
        assert!(serde_json::to_vec(&r).unwrap().len() <= MAX_REPORT_MESSAGE);
        let page = history_reply(&r, 0).unwrap();
        let next = page.next.expect("остаток — на следующей странице") as usize;
        assert!(next < 100 && !page.reports.is_empty());
        assert!(page.reports.iter().all(|r| r.truncated().is_none()));
    }

    #[test]
    fn history_reply_rejects_inconsistent_answers() {
        let mk = |history: Option<Vec<ScanReport>>, total, next, cloud| {
            IpcResponse::new(
                SchemaVersion::V20,
                "11111111-1111-4111-8111-111111111111".into(),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                history,
                total,
                next,
                cloud,
                None,
                None,
                None,
            )
            .unwrap()
        };
        assert!(history_reply(&mk(Some(vec![]), Some(0), None, None), 0).is_some());
        assert!(history_reply(&mk(None, Some(0), None, None), 0).is_none());
        assert!(history_reply(&mk(Some(vec![]), None, None, None), 0).is_none());
        // Следующая страница не дальше этой — зацикливание клиента.
        assert!(history_reply(&mk(Some(vec![]), Some(9), Some(4), None), 4).is_none());
        assert!(history_reply(&mk(Some(vec![]), Some(9), Some(5), None), 4).is_some());
        assert!(
            history_reply(&mk(Some(vec![]), Some(0), None, Some(CloudDevice::None)), 0).is_none()
        );
        assert!(cloud_device(&mk(Some(vec![]), Some(0), None, Some(CloudDevice::None))).is_none());
        assert_eq!(
            cloud_device(&mk(None, None, None, Some(CloudDevice::Forgotten))),
            Some(CloudDevice::Forgotten)
        );
    }

    #[test]
    fn unreadable_history_is_not_an_empty_page() {
        struct Broken;
        impl LocalData for Broken {
            fn export_page(&self, _: &str, _: usize, _: usize) -> Option<HistoryPage> {
                None
            }
            fn forget_device(&self) -> CloudDevice {
                CloudDevice::Failed
            }
        }
        let r = ask_local(&Broken, r#""command":"export_history""#);
        assert_eq!(r.error(), None);
        assert!(
            history_reply(&r, 0).is_none(),
            "клиент скажет «не удалось», а не «история пуста»"
        );
    }

    #[test]
    fn forget_device_reaches_backend_and_nothing_else() {
        for f in [
            CloudDevice::Forgotten,
            CloudDevice::None,
            CloudDevice::Failed,
        ] {
            let h = Files {
                n: 3,
                events: 1,
                per_page: 3,
                forget: f,
            };
            let r = ask_local(&h, r#""command":"forget_device""#);
            assert_eq!(cloud_device(&r), Some(f));
            assert!(
                r.export_reports().is_none()
                    && report_info(&r).is_none()
                    && action_log(&r).is_none()
            );
        }
    }

    #[test]
    fn service_executes_no_actions_over_ipc() {
        // Исправления делает помощник с окном UAC; у службы команды действия нет, а параметры у команд — отказ.
        for body in [
            r#""command":"apply_action","action_id":"enable_firewall""#,
            r#""command":"apply_action""#,
            r#""command":"enable_firewall""#,
            r#""command":"rescan","action_id":"enable_firewall""#,
            r#""command":"action_log","action_id":"enable_firewall""#,
            r#""command":"action_log","params":{"path":"C:\\x"}"#,
        ] {
            let r = ask(&Long, body);
            assert_eq!(r.error(), Some(IpcError::BadRequest), "{body}");
            assert!(r.action_log().is_none(), "{body}");
        }
    }

    #[test]
    fn action_log_sends_latest_records_within_message_limit() {
        let r = ask(&Long, r#""command":"action_log""#);
        let log = action_log(&r).unwrap();
        assert_eq!(log.len(), MAX_LOG);
        // Последние записи, а не первые.
        assert_eq!(
            log.last().unwrap().at(),
            "2026-12-24T10:00:24.0000000000000000024Z"
        );
        assert_eq!(log.last().unwrap().at().len(), 40);
        let wire = serde_json::to_string(&r).unwrap();
        assert!(wire.len() <= MAX_MESSAGE, "{}", wire.len());
        assert_eq!(parse_ipc_response(&wire).unwrap(), r);
        assert!(report_info(&r).is_none());
        // Без журнала — пустой список, а не отказ.
        assert_eq!(
            action_log(&ask(&NoJournal, r#""command":"action_log""#)),
            Some(vec![])
        );
    }

    #[test]
    fn state_codes_match_the_protocol_names() {
        for s in [
            ReportState::NoReport,
            ReportState::Report,
            ReportState::ScanStarted,
            ReportState::ScanRunning,
            ReportState::TooOften,
            ReportState::ScanCanceled,
            ReportState::ScanFailed,
            ReportState::NotRunning,
        ] {
            assert_eq!(
                serde_json::to_string(&s).unwrap(),
                format!("\"{}\"", state_code(s))
            );
        }
    }

    #[test]
    fn request_limit_is_unchanged() {
        // Лимит ответа latest_report — отдельная константа; запрос по-прежнему ≤ MAX_MESSAGE.
        assert_eq!(MAX_MESSAGE, 4096);
        const { assert!(MAX_REPORT_MESSAGE > MAX_MESSAGE) };
    }
}
