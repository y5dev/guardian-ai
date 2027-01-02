// Гейт пользовательских текстов (T-0054): личной поддержки нет — ни адреса, ни заглушки, ни «напишите нам»;
// диагностический пакет из SUPPORT.md скрывает личные сведения. Лежит здесь, потому что `npm test` уже входит в init.sh.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const read = (path) => readFileSync(new URL(`../../../${path}`, import.meta.url), 'utf8');
const support = read('docs/user/SUPPORT.md');
const pages = ['docs/user/GUIDE.md', 'docs/user/FAQ.md', 'docs/user/SUPPORT.md', 'site/index.html'];

test('нет адреса, заглушки и обещаний поддержки', () => {
  for (const path of [...pages, 'apps/desktop/src-tauri/src/startup.rs', 'installer/Package.wxs']) {
    assert.doesNotMatch(
      read(path),
      /АДРЕС КАНАЛА|канал[а-я]* поддержки|mailto:|[\w.+-]+@[\w-]+\.[a-z]{2,}|напишите|в поддержку|мы ответим/i,
      path,
    );
  }
});

test('сказано, что поддержки нет, и есть путь для уязвимостей', () => {
  for (const path of ['docs/user/SUPPORT.md', 'site/index.html']) assert.match(read(path), /Личной поддержки нет/, path);
  assert.ok(support.includes('](../../SECURITY.md)'));
  assert.ok(support.includes('https://github.com/y5dev/guardian-ai/security/advisories/new'));
});

// Команду запускают и в окне администратора, а переменные среды пользователя может подменить любой его процесс.
test('команда не берёт пути из переменных среды и ничего не запускает', () => {
  const block = support.match(/```powershell\r?\n([\s\S]*?)```/)[1];
  for (const [, name] of block.matchAll(/\$\{?env:(\w+)/gi)) assert.match(name, /^(USERNAME|COMPUTERNAME|USERDOMAIN|USERDNSDOMAIN)$/);
  assert.doesNotMatch(block, /^\s*&\s*["'$]|notepad|Start-Process|Invoke-|\.exe\b/im);
  assert.match(block, /Win32_Service -Filter "Name='GuardianAI'"/);
  assert.match(block, /GetFolderPath\('CommonApplicationData'\)/);
});

// SUPPORT.md выполняется в CI (Hide-Private ниже), поэтому его правки ревьюят как код.
// Функцию берём из самого документа и запускаем в Windows PowerShell 5.1 — он есть у каждого пользователя.
test('диагностический пакет скрывает личные сведения', { skip: process.platform !== 'win32' }, () => {
  const hide = support.match(/^function Hide-Private[\s\S]*?^}/m)?.[0];
  assert.ok(hide, 'в SUPPORT.md есть Hide-Private');
  assert.match(support, /Hide-Private \$text \| Set-Content/);

  const secret = [
    'C:\\Users\\Иван Петров\\AppData\\x.exe',
    'D:/Users/other/file',
    'ivan.petrov@example.com',
    'S-1-5-21-111-222-333-1001',
    'адрес 192.0.2.15.',
    '2001:db8::1',
    'fe80::a1b2:c3d4%12',
    '2001:db8:0:0:0:0:0:1',
    'вход: testuser на LAB-PC в LABDOMAIN',
    'узел lab.corp.example',
  ];
  const keep = ['10.0.19045', '12:34:56', 'guardian::service', 'testusers'];
  const script = `[Console]::OutputEncoding = [Text.Encoding]::UTF8
$env:USERNAME = 'testuser'; $env:COMPUTERNAME = 'LAB-PC'; $env:USERDOMAIN = 'LABDOMAIN'; $env:USERDNSDOMAIN = 'lab.corp.example'
${hide}
Hide-Private @'
${[...secret, ...keep].join('\n')}
'@`;
  const out = execFileSync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] },
  );
  for (const s of ['Иван', 'Петров', 'other', 'ivan.petrov', '111-222', '192.0.2.15', 'db8', 'c3d4', 'testuser ', 'LAB-PC', 'LABDOMAIN', 'corp.example'])
    assert.ok(!out.includes(s), `не скрыто: ${s}\n${out}`);
  for (const s of keep) assert.ok(out.includes(s), `лишнее скрытие: ${s}\n${out}`);
});
