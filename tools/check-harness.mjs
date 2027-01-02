#!/usr/bin/env node
// Гейт фабрики агентов: feature_list.json валиден, doc/ игнорируется и не в git, в git нет секретов,
// workflow запускаются только на стандартных бесплатных раннерах GitHub, действия закреплены полным SHA.
// Запуск: node tools/check-harness.mjs (входит в bash init.sh и CI).
import { readdirSync, readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

const STATUSES = ['not_started', 'in_progress', 'passing', 'blocked'];
const err = (what, why, fix) => `ERROR: ${what}\n  WHY: ${why}\n  FIX: ${fix}`;

export function checkFeatures(list) {
  const out = [];
  const features = Array.isArray(list?.features) ? list.features : null;
  if (!features) return [err('feature_list.json: нет массива features', 'реестр — источник правды о готовности', 'верни {"features": [...]}')];
  const ids = new Set();
  for (const f of features) {
    const id = f.id || '(без id)';
    for (const k of ['id', 'title', 'behavior', 'status']) {
      if (!f[k]) out.push(err(`${id}: нет поля ${k}`, 'без него фичу нельзя проверить или назвать', `заполни ${k}`));
    }
    if (!Array.isArray(f.verification) || !f.verification.length) {
      out.push(err(`${id}: пустой verification`, 'готовность доказывается командой, а не словами', 'добавь команду проверки'));
    }
    if (f.status && !STATUSES.includes(f.status)) {
      out.push(err(`${id}: статус «${f.status}»`, `допустимы: ${STATUSES.join(', ')}`, 'исправь статус'));
    }
    if (f.status === 'passing' && !f.evidence) {
      out.push(err(`${id}: passing без evidence`, 'passing без доказательства — ложная готовность', 'запиши дату, коммит, команду и результат'));
    }
    if (ids.has(f.id)) out.push(err(`${id}: дубль id`, 'ссылки issues станут неоднозначными', 'дай уникальный id'));
    ids.add(f.id);
  }
  for (const f of features) {
    for (const d of f.depends_on || []) {
      if (!ids.has(d)) out.push(err(`${f.id}: depends_on ${d} не существует`, 'битая зависимость', 'исправь id или добавь фичу'));
    }
  }
  const wip = features.filter((f) => f.status === 'in_progress').map((f) => f.id);
  if (wip.length > 1) out.push(err(`in_progress больше одной: ${wip.join(', ')}`, 'WIP=1 — иначе начато много, доведено ничего', 'оставь одну in_progress'));
  return out;
}

// Тот же список, что в .claude/hooks/sensitive-guard.js (denyRe); регистронезависимо — Windows.
const SECRET = /(^|\/)(\.env(?!\.example$)[^/]*|\.dev\.vars(?!\.example$)[^/]*|secrets\/.*|[^/]*\.(pfx|p12|pem|snk))$/i;

export function checkRepo(gitignore, tracked) {
  const out = [];
  if (!gitignore.split(/\r?\n/).some((l) => /^\/?doc\/? *$/.test(l))) {
    out.push(err('doc/ нет в .gitignore', 'doc/ — локальная стратегия, репо публичный', 'добавь строку doc/ в .gitignore'));
  }
  for (const f of tracked) {
    if (/^doc\//i.test(f)) out.push(err(`${f} в git`, 'doc/ нельзя публиковать', `git rm --cached -r doc/ и проверь историю`));
    else if (SECRET.test(f)) out.push(err(`${f} в git`, 'секреты и ключи не хранятся в репо', `git rm --cached "${f}", ротируй секрет`));
  }
  return out;
}

// Решение владельца (2026-12-28): CI только на стандартных бесплатных раннерах GitHub — ни self-hosted, ни larger
// runners (для публичного репо они платные). Каждый runs-on — одной строкой ровно ubuntu-latest или windows-latest;
// выражение, список, flow-маппинг, ключ в кавычках или многострочная форма тоже ошибка (не проверить). Fail-closed:
// любая строка вне комментария со словом runs-on / uses, не совпавшая с канонической формой, — ошибка.
// ponytail: построчный разбор, не YAML-парсер. Поэтому checkYamlTricks запрещает целиком приёмы, которыми ключ пишут
// не буквально; в run-скрипте они дадут ложное срабатывание — тогда скрипт выносится в файл.
// Делим по любому переводу строки (и одиночному CR, и NEL/LS/PS): иначе «# коммент\rruns-on: x» спрятал бы ключ.
// Пробел для YAML — только space и tab ([ \t], не \s: в JS \s включает NBSP и прочие Unicode-пробелы, а «NBSP#» для
// YAML — начало скаляра, не комментарий). Unicode-пробелы и NEL/LS/PS запрещает checkYamlTricks; BOM — только в начале.
const lines = (text) => text.replace(/^\ufeff/, '').split(/\r\n|[\n\r\u0085\u2028\u2029]/);
const code = (text) => lines(text).filter((l) => !/^[ \t]*#/.test(l));
// И невидимые символы (Trojan Source в run:): по свойствам Unicode, а не списком — Zs кроме пробела, Cf и
// Default_Ignorable (ZWSP, bidi, soft hyphen, селекторы вариантов, теги). U+FE0F (вариант эмодзи, ⚠️ в ci.yml) — можно.
const ODD_SPACE = /[\u0085\u2028\u2029]|(?! )\p{Zs}|(?!\ufe0f)[\p{Cf}\p{Default_Ignorable_Code_Point}]/u;
export const isWorkflow = (f) => /\.ya?ml$/i.test(f);

// Ключ без слова runs-on/uses в строке: сложный ключ «? "runs-\⏎on"», алиас «*k : x» (при «&k …» в другом месте),
// escape в двойных кавычках «"runs\x2don"». Всё это в workflow запрещено, строки вне комментариев.
// Строка в кавычках на несколько строк тоже: её продолжение, начатое с #, — не комментарий, а code() его пропустит
// («a: {n: "x⏎# ", runs-on: self-hosted}»). Без неё строка на # — комментарий, содержимое run: | или конец plain-скаляра.
function openQuote(l) {
  let q = '';
  for (let i = 0; i < l.length; i++) {
    const c = l[i];
    if (q) {
      if (q === '"' && c === '\\') i++;
      else if (c === q && q === "'" && l[i + 1] === "'") i++;
      else if (c === q) q = '';
    } else if ((c === '"' || c === "'") && (i === 0 || /[ \t[{,:]/.test(l[i - 1]))) q = c;
    else if (c === '#' && (i === 0 || /[ \t]/.test(l[i - 1]))) break;
  }
  return q !== '';
}

export function checkYamlTricks(files) {
  const out = [];
  for (const [name, text] of files) {
    // Все строки, и комментарии тоже: «# x<LS>runs-on: …» и «NBSP#» не должны прятать ключ.
    for (const l of text.replace(/^\ufeff/, '').split(/\r\n|[\n\r]/)) {
      if (ODD_SPACE.test(l)) out.push(err(`${name}: ${JSON.stringify(l.trim())}`, 'Unicode-пробел, невидимый символ или перевод строки NEL/LS/PS: YAML, гейт и ревьюер видят строку по-разному', 'только пробел, tab и \\n; BOM — только в начале файла'));
    }
    for (const l of code(text)) {
      const why = /(^|[ \t[{,])\?([ \t]|$)/.test(l) ? 'сложный ключ (?)' : /(^|[ \t[{,:])\*[^ \t,[\]{}]/.test(l) ? 'алиас (*)' : /"[^"]*\\/.test(l) ? 'escape в двойных кавычках' : openQuote(l) ? 'строка в кавычках на несколько строк' : '';
      if (why) out.push(err(`${name}: ${l.trim()}`, `${why}: так ключ runs-on/uses прячется от построчного гейта`, 'запиши буквально; скрипт с такими символами вынеси в файл'));
    }
  }
  return out;
}

export function checkRunners(files) {
  const out = [];
  for (const [name, text] of files) {
    for (const l of code(text)) {
      // /i: «Runs-On:» — тоже ошибка (fail-closed), каноническая форма — только в нижнем регистре.
      if (/runs-on/i.test(l) && !/^[ \t]*runs-on:[ \t]+(ubuntu|windows)-latest[ \t]*$/.test(l)) {
        out.push(err(`${name}: ${l.trim()}`, 'только стандартные бесплатные раннеры GitHub', 'runs-on: ubuntu-latest | windows-latest'));
      }
    }
  }
  return out;
}

// Действия — только по полному SHA с версией в комментарии: теги и ветки можно переписать. Чужой переиспользуемый
// workflow (job-уровня uses: owner/repo/.github/workflows/...) запрещён даже с SHA: его job'ы гейт не видит. Из
// локального можно только ./.github/workflows/<файл> — его проверяет этот же гейт; локальное действие (./path) нельзя:
// его action.yml гейт не читает.
export function checkUses(files) {
  const out = [];
  for (const [name, text] of files) {
    for (const l of code(text)) {
      if (!/(^|[^\w-])uses([^\w-]|$)/i.test(l) || /^[ \t]*uses:[ \t]+\.\/\.github\/workflows\/[\w.-]+\.[yY][aA]?[mM][lL][ \t]*$/.test(l)) continue;
      if (/\.github\/workflows\//i.test(l)) {
        out.push(err(`${name}: ${l.trim()}`, 'чужой переиспользуемый workflow: его job\'ы и раннеры гейт не проверяет', 'перенеси job\'ы в свой workflow или ./.github/workflows/'));
      } else if (!/^[ \t]*(-[ \t]+)?uses:[ \t]+[\w.-]+\/[\w.\/-]+@[0-9a-f]{40}[ \t]+#[ \t]*v\d[^ \t]*[ \t]*$/.test(l)) {
        out.push(err(`${name}: ${l.trim()}`, 'тег или ветку можно подменить, action.yml локального действия гейт не проверяет', 'uses: owner/repo@<полный SHA> # vX.Y.Z'));
      }
    }
  }
  return out;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const workflows = readdirSync('.github/workflows').filter(isWorkflow).map((f) => [f, readFileSync(`.github/workflows/${f}`, 'utf8')]);
  const errors = [
    ...checkFeatures(JSON.parse(readFileSync('feature_list.json', 'utf8'))),
    ...checkRepo(readFileSync('.gitignore', 'utf8'), execFileSync('git', ['ls-files'], { encoding: 'utf8' }).split('\n').filter(Boolean)),
    ...checkRunners(workflows),
    ...checkUses(workflows),
    ...checkYamlTricks(workflows),
  ];
  if (errors.length) {
    console.error(errors.join('\n'));
    process.exit(1);
  }
  console.log('check-harness: OK');
}
