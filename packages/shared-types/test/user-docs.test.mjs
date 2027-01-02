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

// Запуск чужого, чтение подменяемых переменных среды и запись на диск.
const forbidden = /^\s*&\s*["'$]|notepad|Start-Process|Invoke-|\.exe\b|(?<![\w-])(ii|saps|iex)(?![\w-])|GetEnvironmentVariable|Set-Content|Add-Content|Out-File|Tee-Object|New-Item/im;
const command = support.match(/```powershell\r?\n([\s\S]*?)```/)[1];

test('запрет ловит каждый вариант записи', () => {
  for (const s of ['ii $file', '  II .', 'saps calc', '$x | iex', 'IEX($x)', "[Environment]::GetEnvironmentVariable('TEMP')", "[System.Environment]::getenvironmentvariable('TEMP', 'User')"])
    assert.match(s, forbidden, s);
});

// Команду запускают и в окне администратора, а переменные среды пользователя может подменить любой его процесс.
test('команда не берёт пути из переменных среды и ничего не запускает', () => {
  for (const [, name] of command.matchAll(/\$\{?env:(\w+)/gi)) assert.match(name, /^(USERNAME|COMPUTERNAME|USERDOMAIN|USERDNSDOMAIN)$/);
  assert.doesNotMatch(command, forbidden);
  assert.match(command, /Win32_Service -Filter "Name='GuardianAI'"/);
  assert.match(command, /GetFolderPath\('CommonApplicationData'\)/);
});

// Список разрешённого: всего, чего в команде нет сейчас, в ней быть не должно (в том числе записи на диск).
// Команду разбирает PowerShell (AST), а не регулярное выражение; разбор ничего не выполняет.
const inspect = `
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$commands = 'Get-CimInstance', 'Format-List', 'Get-Item', 'Get-Service', 'Get-WinEvent', 'Get-Content', 'Join-Path', 'Out-String', 'Hide-Private'
$methods = '[regex]::Escape', '[Environment]::GetFolderPath'
$json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd()))
$result = foreach ($code in (ConvertFrom-Json $json)) {
  $parseErrors = $null
  $ast = [Management.Automation.Language.Parser]::ParseInput($code, [ref]$null, [ref]$parseErrors)
  $bad = @(
    $parseErrors | ForEach-Object { "разбор: $($_.Message)" }
    foreach ($node in $ast.FindAll({ $true }, $true)) {
      $ok = switch ($node.GetType().Name) {
        # & разрешён только перед блоком кода на месте (его содержимое проверяется здесь же).
        'CommandAst' {
          if ($node.InvocationOperator -eq 'Unknown') { $commands -contains $node.GetCommandName() }
          else { $node.InvocationOperator -eq 'Ampersand' -and $node.CommandElements[0] -is [Management.Automation.Language.ScriptBlockExpressionAst] }
        }
        'InvokeMemberExpressionAst' { $methods -contains "$($node.Expression)::$($node.Member)" }
        'TypeExpressionAst' { 'regex', 'Environment' -contains $node.TypeName.FullName }
        'FileRedirectionAst' { $false }
        'MergingRedirectionAst' { $node.Extent.Text -eq '*>&1' }
        # Приведение типа и присваивание не переменной тоже пишут на диск: [IO.StreamWriter]'f', $x.Attributes = …
        'ConvertExpressionAst' { $false }
        'TypeConstraintAst' { $false }
        'UsingStatementAst' { $false }
        'AssignmentStatementAst' { $node.Left -is [Management.Automation.Language.VariableExpressionAst] -and $node.Left.VariablePath.IsUnqualified }
        # \${C:\\путь} — это файл.
        'VariableExpressionAst' { -not $node.VariablePath.IsDriveQualified -or $node.VariablePath.DriveName -eq 'env' }
        default { $true }
      }
      if (-not $ok) { "$($node.GetType().Name): $($node.Extent.Text)" }
    }
  )
  , $bad
}
ConvertTo-Json -InputObject @($result) -Depth 3 -Compress`;

const notAllowed = (codes) =>
  JSON.parse(
    execFileSync(
      process.platform === 'win32' ? 'powershell.exe' : 'pwsh',
      ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(inspect, 'utf16le').toString('base64')],
      { encoding: 'utf8', input: Buffer.from(JSON.stringify(codes)).toString('base64'), stdio: ['pipe', 'pipe', 'ignore'] },
    ),
  );

test('в команде только разрешённые команды и методы, на диск она не пишет', () => {
  const extra = [
    '> out.txt', "'x' >> out.txt", 'Get-Service 2> err.txt', 'Get-Service *> all.txt', 'Get-Service > $null',
    "[IO.File]::WriteAllText('f', 'x')", '$text | Export-Csv f.csv', 'Copy-Item a b', 'Move-Item a b', 'Get-Process',
    'ii $file', 'saps calc', '$x | iex', 'IEX($x)', "[Environment]::GetEnvironmentVariable('TEMP')",
    "& 'C:\\\\x'", '& $x', '. .\\\\x.ps1', 'notepad', 'Start-Process calc', 'Invoke-Expression $x', 'cmd.exe /c x',
    'Set-Content f x', 'Add-Content f x', '$text | Out-File f', '$text | Tee-Object f', 'New-Item f',
    "$x = [IO.StreamWriter]'f'", "'f' -as [IO.StreamWriter]", "${C:\\\\f} = 'x'", "(Get-Item f).Attributes = 'Hidden'", "(Get-Item f).Delete()",
  ];
  const [current, ...got] = notAllowed([command, ...extra.map((s) => `${command}\n${s}`)]);
  assert.deepEqual(current, []);
  extra.forEach((s, i) => assert.ok(got[i].length > 0, `не поймано: ${s}`));
});

// SUPPORT.md выполняется в CI (Hide-Private ниже), поэтому его правки ревьюят как код.
// Функцию берём из самого документа и запускаем в Windows PowerShell 5.1 — он есть у каждого пользователя.
test('диагностический пакет скрывает личные сведения', { skip: process.platform !== 'win32' }, () => {
  const hide = support.match(/^function Hide-Private[\s\S]*?^}/m)?.[0];
  assert.ok(hide, 'в SUPPORT.md есть Hide-Private');
  assert.match(command, /^Hide-Private \$text\r?$/m);

  const secret = [
    'C:\\Users\\Иван Петров\\AppData\\x.exe',
    'D:/Users/other/file',
    'ivan.petrov@example.com',
    'S-1-5-21-111-222-333-1001',
    'S-1-12-1-444444444-555555555-666666666-777777777',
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
  for (const s of ['Иван', 'Петров', 'other', 'ivan.petrov', '111-222', '555555555', '192.0.2.15', 'db8', 'c3d4', 'testuser ', 'LAB-PC', 'LABDOMAIN', 'corp.example'])
    assert.ok(!out.includes(s), `не скрыто: ${s}\n${out}`);
  for (const s of keep) assert.ok(out.includes(s), `лишнее скрытие: ${s}\n${out}`);
});

// Runner CI повышен, поэтому здесь же проверяется окно администратора. Вывод не печатается: в нём журнал машины.
for (const shell of ['powershell.exe', 'pwsh.exe']) {
  test(`команда целиком выводит разделы в окно: ${shell}`, { skip: process.platform !== 'win32' }, () => {
    const script = `[Console]::OutputEncoding = [Text.Encoding]::UTF8\n${command}`;
    const out = execFileSync(shell, ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      maxBuffer: 16 * 1024 * 1024,
    });
    for (const head of ['== Windows', '== Версия службы', '== Состояние службы', '== Сообщения Guardian', '== Журнал службы'])
      assert.ok(out.includes(head), `нет раздела ${head}`);
  });
}
