#!/usr/bin/env node
// Гейт каталога данных (T-0014): docs/data-inventory.json валиден, раздел каталога в docs/DATA_INVENTORY.md
// сгенерирован из него, и каждый сборщик ссылается на запись маркером «data-inventory: DI-NNN».
// Запуск: node tools/check-data-inventory.mjs (входит в bash init.sh и CI); --write — перегенерировать раздел.
import { readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

const JSON_PATH = 'docs/data-inventory.json';
const DOC_PATH = 'docs/DATA_INVENTORY.md';
const TRUST_PATH = 'docs/trust/DATA.md';
const FIELDS = ['title', 'collected', 'source', 'purpose', 'storage', 'retention', 'anonymization', 'access', 'status', 'status_public'];
const LEAVES = {
  never: 'нет, никогда — даже при включённом облаке',
  on_consent: 'по умолчанию нет; только обезличенным событием после решения владельца и согласия пользователя',
  credential_to_cloud: 'да, как учётные данные: при каждом запросе к облаку, только когда облако включено (по умолчанию выключено)',
  revocation_on_consent: 'да, только запрос отзыва к центру сертификации после согласия в окне UAC',
  download_on_consent: 'сами данные — нет; сервер, с которого скачиваются файлы, видит IP-адрес, время и имя программы, только после согласия в окне UAC',
};
const err = (what, why, fix) => `ERROR: ${what}\n  WHY: ${why}\n  FIX: ${fix}`;

export function checkInventory(inv) {
  const entries = Array.isArray(inv?.entries) ? inv.entries : null;
  if (!entries) return [err(`${JSON_PATH}: нет массива entries`, 'каталог — источник правды о собираемых данных', 'верни {"entries": [...]}')];
  const out = [];
  if (!Array.isArray(inv.not_collected) || !inv.not_collected.length) {
    out.push(err('not_collected пуст', 'явный список «что не собираем» — обещание пользователю', 'перечисли, что не собирается'));
  }
  const ids = new Set();
  for (const x of entries) {
    const id = x.id || '(без id)';
    if (!/^DI-\d{3}$/.test(x.id || '')) out.push(err(`${id}: id не в формате DI-NNN`, 'на id ссылаются сборщики', 'дай id вида DI-016'));
    if (ids.has(x.id)) out.push(err(`${id}: дубль id`, 'ссылка сборщика станет неоднозначной', 'дай уникальный id'));
    ids.add(x.id);
    for (const k of FIELDS) {
      if (typeof x[k] !== 'string' || !x[k].trim()) out.push(err(`${id}: нет поля ${k}`, 'для каждого элемента данных нужно знать что, откуда, зачем, где, сколько и кто видит', `заполни ${k}`));
    }
    if (!(x.leaves_device in LEAVES)) {
      out.push(err(`${id}: leaves_device «${x.leaves_device}»`, `допустимы: ${Object.keys(LEAVES).join(', ')}`, 'по умолчанию ничего не уходит с устройства; credential_to_cloud — только для учётных данных облака'));
    }
    const status = String(x.status ?? '');
    const pub = String(x.status_public ?? '');
    if ((status.startsWith('planned') && /^реализовано/i.test(pub)) || (status.includes('частично') && /(?<!не )реализовано(?! частично)/i.test(pub))) {
      out.push(err(`${id}: status_public «${pub}» сильнее status`, 'страница доверия не обещает того, чего нет в коде', 'planned — не «реализовано»; «частично» — только «реализовано частично»'));
    }
    for (const [, kind] of String(x.schema ?? '').matchAll(/kind=(\w+)/g)) {
      if (!Object.hasOwn(EVENTS, kind)) out.push(err(`${id}: kind=${kind} нет в EVENTS`, 'вид события молча пропадёт со страницы доверия', 'добавь название в EVENTS'));
    }
  }
  return out;
}

// Файл — сборщик, если лежит в agent/src/collectors/ или читает систему штатными API (реестр, WMI, журналы, центр
// безопасности, брандмауэр, службы, планировщик, Windows Update, подпись, процессы) — в Rust или через PowerShell/reg.exe.
// ponytail: эвристика по именам API; сборщик через нестандартный API пройдёт — ловит ревью, расширяй список.
const COLLECTOR_DIR = /^agent\/src\/collectors\//i;
const DESKTOP = /^apps\/desktop\//i;
// Модули windows/windows-sys в любой форме импорта: `Win32::System::Registry`, `{Registry::*, Wmi::*}`, `, ToolHelp`.
// Только вместе с Win32 в файле: иначе `, Registry` в обычном TS-импорте — ложное срабатывание.
const WIN32_MODULE = /(::|\{|,)\s*(Registry|Wmi|SecurityCenter|Services|TaskScheduler|UpdateAgent|ApplicationInstallationAndServicing|ToolHelp|Threading|ProcessStatus|WindowsFirewall|WinTrust)\b/;
// Имена функций и интерфейсов — не зависят от формы импорта. Журнал событий: только чтение; запись своего
// журнала (ReportEventW) — не сбор.
const READ_FN = /\b(RegOpenKeyEx|RegQueryValueEx|RegEnumKeyEx|CreateToolhelp32Snapshot|EnumProcesses|QueryFullProcessImageName|IWbemLocator|WinVerifyTrust|OpenSCManager|EnumServicesStatusEx|ITaskService|IUpdateSession|INetFwPolicy2|EvtQuery|EvtSubscribe|EvtNext|OpenEventLog|ReadEventLog)|\b(winreg|wmi)::/;
const SHELL = new RegExp([
  String.raw`\bGet-(Mp[A-Za-z]+|NetFirewall[A-Za-z]+|CimInstance|WmiObject|WinEvent|EventLog|ItemProperty|ScheduledTask|AuthenticodeSignature|Process)\b`,
  String.raw`\b(wevtutil|schtasks|tasklist)\b`,
  String.raw`\breg(\.exe)?\s+query\b`,
].join('|'), 'i');
const readsSystem = (text) => SHELL.test(text) || READ_FN.test(text) || (/\bWin32\b/.test(text) && WIN32_MODULE.test(text));
const CODE = /\.(rs|ts|tsx|js|mjs|cjs|ps1|psm1)$/i;
// Тестовый код не попадает к пользователю: интеграционные тесты вправе читать систему (например, журнал своей службы).
const TEST = /(^|\/)tests?\/|\.test\.[a-z]+$/i;
const MARKER = /data-inventory:\s*(DI-\d{3}(?:\s*,\s*DI-\d{3})*)/g;

export function checkCollectors(files, ids) {
  const out = [];
  for (const { path, text } of files) {
    // Десктоп данных не собирает (ARCHITECTURE): там любое чтение системы — ошибка, маркер не помогает.
    if (DESKTOP.test(path) && CODE.test(path) && readsSystem(text)) {
      out.push(err(`${path}: десктоп читает систему`, 'собирает только служба; данные из десктопа для службы недоверенные', 'перенеси чтение в службу (agent/) и запроси результат по IPC'));
      continue;
    }
    if (!COLLECTOR_DIR.test(path) && !(CODE.test(path) && !TEST.test(path) && readsSystem(text))) continue;
    const refs = [...text.matchAll(MARKER)].flatMap((m) => m[1].split(/\s*,\s*/));
    if (!refs.length) {
      out.push(err(`${path}: сборщик без ссылки на каталог`, 'каждый собираемый элемент данных описан в docs/DATA_INVENTORY.md', 'добавь запись в docs/data-inventory.json и комментарий «data-inventory: DI-NNN» в файл'));
    }
    for (const r of refs) {
      if (!ids.has(r)) out.push(err(`${path}: ${r} нет в каталоге`, 'ссылка на несуществующую запись', `добавь ${r} в ${JSON_PATH} или исправь ссылку`));
    }
  }
  return out;
}

export function renderInventory(inv) {
  const row = (k, v) => `- **${k}:** ${v}`;
  const sections = inv.entries.map((x) => [
    `### ${x.id}. ${x.title}`, '',
    row('Что собирается', x.collected), row('Откуда', x.source), row('Зачем', x.purpose), row('Где хранится', x.storage),
    row('Сколько хранится', x.retention), row('Уходит ли с устройства', LEAVES[x.leaves_device] ?? x.leaves_device),
    row('Обезличивание', x.anonymization), row('Кто имеет доступ', x.access),
    ...(x.schema ? [row('Схема событий', x.schema)] : []), row('Статус', x.status),
  ].join('\n'));
  sections.push(['### Что не собирается', '', ...inv.not_collected.map((s) => `- ${s}`)].join('\n'));
  return sections.join('\n\n') + '\n';
}

// Перечень для страницы доверия: только пользовательские формулировки (status_public, при нужде retention_public),
// из поля schema — лишь виды событий. Внутренние подробности остаются в DATA_INVENTORY.md.
const EVENTS = {
  protection_state_changed: 'изменилось состояние защиты',
  update_missing: 'давно не ставились обновления',
  check_failed: 'не удалось проверить',
  threat_detected: 'обнаружена угроза',
  autostart_added: 'новая запись в автозапуске',
  program_installed: 'установлена программа',
  unusual_connection: 'необычное соединение',
};

export function renderTrust(inv) {
  const row = (k, v) => `- **${k}:** ${v}`;
  const sections = inv.entries.map((x) => {
    const kinds = Object.keys(EVENTS).filter((k) => new RegExp(`\\b${k}\\b`).test(x.schema ?? ''));
    return [
      `### ${x.id}. ${x.title}`, '',
      row('Сейчас', x.status_public), row('Уходит ли с устройства', LEAVES[x.leaves_device] ?? x.leaves_device),
      row('Сколько хранится', x.retention_public ?? x.retention),
      ...(kinds.length ? [row('События', kinds.map((k) => EVENTS[k]).join('; '))] : []),
    ].join('\n');
  });
  sections.push(['### Что не собирается', '', ...inv.not_collected.map((s) => `- ${s}`)].join('\n'));
  return sections.join('\n\n') + '\n';
}

const BEGIN = '<!-- inventory:begin -->\n';
const END = '<!-- inventory:end -->';

// Возвращает документ с перегенерированным разделом или null, если маркеров нет.
export function syncDoc(doc, inv, render = renderInventory) {
  const a = doc.indexOf(BEGIN);
  const b = doc.indexOf(END);
  if (a < 0 || b < a) return null;
  return doc.slice(0, a + BEGIN.length) + render(inv) + doc.slice(b);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const inv = JSON.parse(readFileSync(JSON_PATH, 'utf8'));
  const errors = checkInventory(inv);
  if (!errors.length) {
    for (const [path, render] of [[DOC_PATH, renderInventory], [TRUST_PATH, renderTrust]]) {
      const doc = readFileSync(path, 'utf8');
      const synced = syncDoc(doc, inv, render);
      if (synced === null) errors.push(err(`${path}: нет маркеров ${BEGIN.trim()} … ${END}`, 'раздел каталога генерируется из JSON', 'верни маркеры'));
      else if (process.argv.includes('--write')) writeFileSync(path, synced);
      else if (synced !== doc) errors.push(err(`${path} расходится с ${JSON_PATH}`, 'документ и машиночитаемый каталог должны совпадать', 'node tools/check-data-inventory.mjs --write'));
    }
  }
  const self = /^tools\/check-data-inventory(\.test)?\.mjs$/;
  const files = execFileSync('git', ['ls-files'], { encoding: 'utf8' }).split('\n').filter((p) => p && !self.test(p))
    .filter((p) => COLLECTOR_DIR.test(p) || CODE.test(p)).map((path) => ({ path, text: readFileSync(path, 'utf8') }));
  errors.push(...checkCollectors(files, new Set((inv.entries || []).map((x) => x.id))));
  if (errors.length) {
    console.error(errors.join('\n'));
    process.exit(1);
  }
  console.log(`check-data-inventory: OK (${inv.entries.length} записей)`);
}
