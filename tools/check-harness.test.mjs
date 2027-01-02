import assert from 'node:assert';
import { test } from 'node:test';
import { checkFeatures, checkRepo, checkRunners, checkUses, checkYamlTricks, isWorkflow } from './check-harness.mjs';

const f = (o) => ({ id: 'F1', title: 't', behavior: 'b', status: 'not_started', verification: ['x'], ...o });

test('valid feature list passes', () => {
  assert.deepStrictEqual(checkFeatures({ features: [f(), f({ id: 'F2', depends_on: ['F1'] })] }), []);
});

test('rejects passing without evidence, two in_progress, broken depends_on', () => {
  assert.strictEqual(checkFeatures({ features: [f({ status: 'passing' })] }).length, 1);
  assert.strictEqual(checkFeatures({ features: [f({ status: 'in_progress' }), f({ id: 'F2', status: 'in_progress' })] }).length, 1);
  assert.strictEqual(checkFeatures({ features: [f({ depends_on: ['F9'] })] }).length, 1);
});

test('repo: doc/ must be ignored and untracked, secrets untracked', () => {
  assert.deepStrictEqual(checkRepo('doc/\r\n', ['README.md', '.env.example', 'docs/x.md']), []);
  assert.strictEqual(checkRepo('node_modules/\n', []).length, 1);
  // «doc/<NBSP>» — для git другой шаблон, doc/ не игнорируется.
  assert.strictEqual(checkRepo('doc/\u00a0\n', []).length, 1);
  // git срезает в конце строки только пробелы, не tab: «doc/<tab>» не игнорирует doc/.
  assert.deepStrictEqual(checkRepo('/doc/  \n', []), []);
  assert.strictEqual(checkRepo('doc/\t\n', []).length, 1);
  assert.strictEqual(checkRepo('doc/\n', ['doc/plan.md', '.env', 'app/.env.local', 'certs/sign.pfx', 'secrets/k', 'api/.dev.vars', 'Doc/x', 'KEY.PEM']).length, 8);
});

test('workflows: runs-on только стандартные бесплатные раннеры GitHub', () => {
  assert.deepStrictEqual(checkRunners([['ci.yml', 'jobs:\n  a:\n    runs-on: ubuntu-latest\n  b:\n    runs-on: windows-latest \n    # runs-on: [self-hosted, linux]\n']]), []);
  assert.strictEqual(checkRunners([['ci.yml', '  a:\n    runs-on: [self-hosted, linux, x64, guardian]\n  b:\n    runs-on: ubuntu-latest-4-cores\n  c:\n    runs-on: ${{ matrix.os }}\n  d:\n    runs-on: [ubuntu-latest]\n']]).length, 4);
  // Любое другое упоминание runs-on вне комментария — ошибка: выражение, flow-маппинг, ключ в кавычках, сложный ключ.
  for (const bad of [
    '    runs-on: ${{ vars.RUNNER }}',
    '    runs-on: ubuntu-latest # коммент',
    'jobs: {a: {runs-on: self-hosted}}',
    '  a: { runs-on: ubuntu-latest, steps: [] }',
    '    "runs-on": self-hosted',
    // Одиночный CR и LS — тоже перевод строки: ключ не прячется за комментарием.
    '    # коммент\rruns-on: self-hosted',
    '    # коммент\u2028runs-on: self-hosted',
    "    'runs-on': ubuntu-latest",
    '    ? runs-on\n    : self-hosted',
    '    runs-on:\n      group: big',
  ]) assert.strictEqual(checkRunners([['ci.yml', `jobs:\n  a:\n${bad}\n`]]).length, 1, bad);
});

const SHA = '3d3c42e5aac5ba805825da76410c181273ba90b1';
test('workflows: uses — только полный SHA с версией в комментарии или локальный путь', () => {
  assert.deepStrictEqual(checkUses([['ci.yml', [
    `      - uses: actions/checkout@${SHA} # v7.0.1`,
    `      - uses: Swatinem/rust-cache@${SHA} # v2.9.3`,
    `        uses: actions/upload-artifact@${SHA} # v4.6.2`,
    '    uses: ./.github/workflows/reusable.yml',
    '      # - uses: actions/checkout@v4',
  ].join('\n')]]), []);
  for (const bad of [
    '      - uses: actions/checkout@v4',
    '      - uses: actions/checkout@main',
    '      - uses: actions/checkout',
    '      - uses: actions/checkout@3d3c42e',
    `      - uses: actions/checkout@${SHA}`,
    `      - uses: actions/checkout@${SHA} # latest`,
    '      - uses: docker://alpine:3',
    // Локальное действие: его action.yml гейт не читает, внутри может быть тег.
    '      - uses: ./.github/actions/setup',
    '      - uses: ./.github/workflows/nested/x.yml',
    `      # коммент\r      - uses: actions/checkout@v4`,
    `      - uses: "actions/checkout@${SHA}" # v7.0.1`,
    '    steps: [{uses: actions/checkout@v4}]',
    `      - {uses: actions/checkout@${SHA}} # v7.0.1`,
    '      - "uses": actions/checkout@v4',
    '      - uses: >-\n          actions/checkout@v4',
    // Чужой переиспользуемый workflow (job-уровень) — ошибка даже с SHA.
    `    uses: octo/ci/.github/workflows/build.yml@${SHA} # v1.0.0`,
    '    uses: octo/ci/.github/workflows/build.yml@main',
  ]) assert.strictEqual(checkUses([['ci.yml', `jobs:\n  a:\n${bad}\n`]]).length, 1, bad);
});

test('workflows: ключ, записанный не буквально, — ошибка', () => {
  const ok = [
    '    runs-on: ubuntu-latest',
    '        path: installer/out/*-unsigned.msi',
    '        run: echo "ok" # что? где?',
    "        run: echo 'a\\b'",
    '        name: "foo " # коммент с "кавычкой',
    "        run: echo don't 'a # b' \"c\" ''",
    "        name: 'it''s'",
    '      # ? "runs-\\ *k',
  ].join('\n');
  assert.deepStrictEqual(checkYamlTricks([['ci.yml', ok]]), []);
  for (const bad of [
    '    ? "runs-\\\n      on"\n    : self-hosted',
    '    ? runs-on\n    : self-hosted',
    '    {? runs-on : self-hosted}',
    '    name: &k "runs\\x2don"',
    '    *k : self-hosted',
    '    <<: *defaults',
    '    "r\\u0075ns-on": self-hosted',
    '    { "runs-\\\n on": self-hosted }',
    // Продолжение строки в кавычках, начатое с #, — не комментарий.
    '    a: {name: "abc\n    # ", runs-on: self-hosted}',
    "      - {name: 'abc\n      # ', uses: actions/checkout@v4}",
    '    env: { X: "}\n    # ", runs-on: self-hosted }',
  ]) assert.strictEqual(checkYamlTricks([['ci.yml', `jobs:\n  a:\n${bad}\n`]]).length, 1, bad);
});

// Для YAML пробел — только space и tab; NBSP и прочие Unicode-пробелы — часть скаляра, а не отступ.
test('workflows: Unicode-пробелы и переводы строк, регистр ключей, алиас, расширение', () => {
  const all = (t) => [checkRunners, checkUses, checkYamlTricks].flatMap((c) => c([['ci.yml', t]]));
  // «NBSP#» — не комментарий: ключ за ним виден и гейт падает.
  assert.ok(checkRunners([['ci.yml', '  a:\n    \u00a0# x\n    runs-on: ubuntu-latest\n    \u00a0#runs-on: self-hosted']]).length >= 1);
  assert.ok(checkUses([['ci.yml', '      \u00a0# - uses: evil/act@main']]).length >= 1);
  assert.ok(checkUses([['ci.yml', '    \u00a0# uses: octo/ci/.github/workflows/b.yml@main']]).length >= 1);
  for (const ch of ['\u0085', '\u00a0', '\u1680', '\u2000', '\u200a', '\u2028', '\u2029', '\u202f', '\u205f', '\u3000', '\ufeff']) {
    assert.strictEqual(checkYamlTricks([['ci.yml', `jobs:\n  a:\n    # коммент${ch}x\n`]]).length, 1, ch.codePointAt(0).toString(16));
  }
  // «LS#» внутри flow-маппинга.
  assert.ok(all('  a: {name: x,\u2028# , runs-on: self-hosted}').length >= 1);
  // BOM в начале файла — можно, в т. ч. перед комментарием.
  assert.deepStrictEqual(all('\ufeff# runs-on: [self-hosted]\njobs:\n  a:\n    runs-on: ubuntu-latest\n'), []);
  // Другой регистр ключа — ошибка.
  for (const bad of ['    Runs-On: self-hosted', '    RUNS-ON: ubuntu-latest', `      - Uses: actions/checkout@${SHA} # v7.0.1`, '      - USES: evil/act@main']) {
    assert.ok(all(`jobs:\n  a:\n${bad}\n`).length >= 1, bad);
  }
  // Алиас с любым именем, не только [\w-].
  for (const bad of ['    runs-on: *.k', '    <<: *я', '    x: [*.b]']) assert.strictEqual(checkYamlTricks([['ci.yml', bad]]).length, 1, bad);
  assert.ok(isWorkflow('ci.yml') && isWorkflow('CI.YML') && isWorkflow('a.Yaml') && !isWorkflow('x.yml.bak'));
  assert.deepStrictEqual(checkUses([['ci.yml', '    uses: ./.github/workflows/R.YML']]), []);
  // Без учёта регистра — только расширение; ./.GITHUB/WORKFLOWS — другой каталог, его файл гейт не читает.
  assert.strictEqual(checkUses([['ci.yml', '    uses: ./.GITHUB/WORKFLOWS/x.yml']]).length, 1);
  // Невидимые не-пробелы (Trojan Source в run:): ZWSP, LRM/RLM, bidi, word joiner, soft hyphen. U+FE0F (⚠️) — можно.
  for (const ch of ['\u00ad', '\u200b', '\u200f', '\u202a', '\u202e', '\u2060', '\u2064', '\u2066', '\u2069', '\u061c', '\u180e', '\u3164', '\ufe00', '\u{e0020}', '\u{e0100}']) {
    assert.strictEqual(checkYamlTricks([['ci.yml', `jobs:\n  a:\n    steps:\n      - run: echo ok${ch} # x\n`]]).length, 1, ch.codePointAt(0).toString(16));
  }
  assert.deepStrictEqual(checkYamlTricks([['ci.yml', '      - run: echo "### \u26a0\ufe0f предупреждение"\n']]), []);
});
