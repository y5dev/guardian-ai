import assert from 'node:assert';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { checkInventory, checkCollectors, renderInventory, renderTrust, syncDoc } from './check-data-inventory.mjs';

const FIELDS = ['title', 'collected', 'source', 'purpose', 'storage', 'retention', 'anonymization', 'access', 'status', 'status_public'];
const e = (o) => ({ id: 'DI-001', leaves_device: 'never', ...Object.fromEntries(FIELDS.map((k) => [k, 'x'])), ...o });
const inv = (entries, not_collected = ['пароли']) => ({ entries, not_collected });

test('valid inventory passes', () => {
  assert.deepStrictEqual(checkInventory(inv([e(), e({ id: 'DI-002', leaves_device: 'on_consent' }), e({ id: 'DI-003', leaves_device: 'credential_to_cloud' }), e({ id: 'DI-004', leaves_device: 'revocation_on_consent' })])), []);
});

test('rejects missing field, bad id, duplicate, unknown leaves_device, empty not_collected', () => {
  assert.strictEqual(checkInventory(inv([e({ access: '' })])).length, 1);
  assert.strictEqual(checkInventory(inv([e({ id: 'D1' })])).length, 1);
  assert.strictEqual(checkInventory(inv([e(), e()])).length, 1);
  assert.strictEqual(checkInventory(inv([e({ leaves_device: 'always' })])).length, 1);
  assert.strictEqual(checkInventory(inv([e()], [])).length, 1);
  assert.strictEqual(checkInventory({}).length, 1);
});

const errorsFor = (o) => checkInventory(inv([e(o)])).length;

test('status_public must not claim more than status: planned is not «реализовано»', () => {
  assert.strictEqual(errorsFor({ status: 'planned', status_public: 'реализовано' }), 1);
  assert.strictEqual(errorsFor({ status: 'planned; переключатель выключен', status_public: 'Реализовано частично' }), 1);
  assert.strictEqual(errorsFor({ status: 'planned', status_public: 'пока не реализовано' }), 0);
});

test('status_public must not claim more than status: partial is not a bare «реализовано»', () => {
  assert.strictEqual(errorsFor({ status: 'implemented частично: CLI', status_public: 'реализовано: отчёты' }), 1);
  assert.strictEqual(errorsFor({ status: 'implemented частично', status_public: 'реализовано частично; реализовано всё' }), 1);
  assert.strictEqual(errorsFor({ status: 'implemented частично', status_public: 'реализовано частично: отчёты' }), 0);
  assert.strictEqual(errorsFor({ status: 'implemented частично', status_public: 'пока не реализовано' }), 0);
});

test('unknown event kind in schema is an error, not silently dropped from the trust page', () => {
  assert.strictEqual(errorsFor({ schema: 'SecurityEvent: kind=usb_inserted' }), 1);
  assert.strictEqual(errorsFor({ schema: 'SecurityEvent: kind=check_failed или kind=usb_inserted' }), 1);
  assert.strictEqual(errorsFor({ schema: 'SecurityEvent: component=x, kind=threat_detected' }), 0);
});

test('every event kind of the shared schema has a user-facing name', () => {
  const schema = JSON.parse(readFileSync(new URL('../packages/shared-types/schema/guardian.schema.json', import.meta.url), 'utf8'));
  for (const kind of schema.$defs.EventKind.enum) {
    assert.ok(renderTrust(inv([e({ schema: `kind=${kind}` })])).includes('**События:**'), kind);
  }
});

const ids = new Set(['DI-001', 'DI-002']);
const f = (path, text) => ({ path, text });

test('collectors: file in agent/src/collectors/ needs a marker with known ids', () => {
  assert.deepStrictEqual(checkCollectors([f('agent/src/collectors/defender.rs', '// data-inventory: DI-001, DI-002\nfn x() {}')], ids), []);
  assert.strictEqual(checkCollectors([f('agent/src/collectors/defender.rs', 'fn x() {}')], ids).length, 1);
  assert.strictEqual(checkCollectors([f('agent/src/collectors/fw.rs', '// data-inventory: DI-099')], ids).length, 1);
  assert.strictEqual(checkCollectors([f('Agent/Src/Collectors/x.rs', '')], ids).length, 1);
});

test('collectors: system read APIs anywhere need a marker', () => {
  const bad = [
    f('agent/src/lib.rs', 'use windows::Win32::System::Registry::RegOpenKeyExW;'),
    f('agent/src/a.rs', 'use winreg::RegKey;'),
    f('agent/src/b.rs', 'let w = wmi::WMIConnection::new(c)?;'),
    f('apps/desktop/src/c.ts', "spawn('powershell', ['Get-MpComputerStatus'])"),
    f('apps/desktop/src/d.ts', "exec('reg query HKLM\\\\Software')"),
    f('agent/src/e.rs', 'use windows::Win32::NetworkManagement::WindowsFirewall::INetFwPolicy2;'),
    f('agent/src/g.rs', 'use windows_sys::Win32::System::EventLog::{EvtQuery, EvtNext};'),
    // групповой импорт модулей
    f('agent/src/h.rs', 'use windows::Win32::System::{Registry::*, Wmi::*};'),
    // сборщик процессов вне collectors/ (как agent/src/process.rs из PR #85)
    f('agent/src/process.rs', 'use windows_sys::Win32::System::Diagnostics::ToolHelp::{\n    CreateToolhelp32Snapshot, Process32FirstW,\n};\nuse windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW};'),
    // имя функции без пути модуля
    f('agent/src/i.rs', 'let h = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, k, 0, KEY_READ, &mut out) };'),
  ];
  assert.strictEqual(checkCollectors(bad, ids).length, bad.length);
  assert.deepStrictEqual(checkCollectors([f('agent/src/lib.rs', '// data-inventory: DI-001\nuse winreg::RegKey;')], ids), []);
  // тестовый код к пользователю не попадает
  assert.deepStrictEqual(checkCollectors([f('agent/tests/service_lifecycle.rs', 'Command::new("wevtutil.exe")'), f('services/cloud/x.test.ts', 'Get-MpComputerStatus')], ids), []);
  // обычный TS-импорт с похожим именем — не сбор (нет Win32)
  assert.deepStrictEqual(checkCollectors([f('apps/desktop/src/a.tsx', "import { Page, Registry } from './pages';")], ids), []);
  // запись своего журнала событий — не сбор
  assert.deepStrictEqual(checkCollectors([f('agent/src/log.rs', 'use windows_sys::Win32::System::EventLog::{RegisterEventSourceW, ReportEventW};')], ids), []);
  assert.deepStrictEqual(checkCollectors([f('agent/src/main.rs', 'fn main() {}'), f('README.md', 'Get-MpComputerStatus')], ids), []);
});

test('desktop never collects: system read is an error even with a marker, tests included', () => {
  assert.strictEqual(checkCollectors([f('apps/desktop/src-tauri/src/lib.rs', '// data-inventory: DI-001\nuse windows::Win32::System::Registry::RegOpenKeyExW;')], ids).length, 1);
  assert.strictEqual(checkCollectors([f('apps/desktop/src/x.test.ts', "spawn('powershell', ['Get-Process'])")], ids).length, 1);
  assert.deepStrictEqual(checkCollectors([f('apps/desktop/src/App.tsx', 'export default function App() {}')], ids), []);
});

test('doc block is generated from inventory and must be in sync', () => {
  const data = inv([e({ title: 'Состояние' })]);
  const doc = 'шапка\n<!-- inventory:begin -->\nстарое\n<!-- inventory:end -->\nхвост\n';
  const fixed = syncDoc(doc, data);
  assert.ok(fixed.includes('DI-001. Состояние'));
  assert.ok(fixed.includes('пароли'));
  assert.ok(fixed.startsWith('шапка\n') && fixed.endsWith('хвост\n'));
  assert.strictEqual(syncDoc(fixed, data), fixed);
  assert.ok(renderInventory(data).includes('нет, никогда'));
  assert.strictEqual(syncDoc('без маркеров', data), null);
});

test('trust page list is generated from inventory: public wording only, planned is not shown as collected', () => {
  const data = inv([
    e({ title: 'Журнал', status: 'implemented (agent/src/x.rs, T-0001)', status_public: 'реализовано', retention: '1 год' }),
    e({ id: 'DI-002', title: 'Будущее', status_public: 'пока не собирается', leaves_device: 'on_consent', retention: 'до отзыва (#330)', retention_public: 'до отзыва', schema: 'SecurityEvent: component=x, kind=update_missing (T-0002) или check_failed' }),
  ]);
  const out = renderTrust(data);
  assert.ok(out.includes('DI-001. Журнал') && out.includes('1 год') && out.includes('нет, никогда'));
  assert.ok(out.includes('**Сейчас:** пока не собирается') && out.includes('**Сколько хранится:** до отзыва\n'));
  assert.ok(out.includes('**События:** давно не ставились обновления; не удалось проверить') && out.includes('пароли'));
  assert.doesNotMatch(out, /T-\d{4}|#\d|\.rs|SecurityEvent/);
  const doc = '<!-- inventory:begin -->\n<!-- inventory:end -->\n';
  assert.strictEqual(syncDoc(doc, data, renderTrust), `<!-- inventory:begin -->\n${out}<!-- inventory:end -->\n`);
});

test('published trust list has no internal references', () => {
  const real = JSON.parse(readFileSync(new URL('../docs/data-inventory.json', import.meta.url), 'utf8'));
  assert.doesNotMatch(renderTrust(real), /T-\d{4}|#\d|\.rs\b|agent\/|ADR|SecurityEvent|ScanReport/);
});
