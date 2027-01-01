#!/usr/bin/env node
// Гейт фабрики агентов: feature_list.json валиден, doc/ игнорируется и не в git, в git нет секретов,
// workflow запускаются только на стандартных бесплатных раннерах GitHub.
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
  if (!gitignore.split(/\r?\n/).some((l) => /^\/?doc\/?\s*$/.test(l))) {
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
// выражение, список или многострочная форма тоже ошибка (не проверить).
export function checkRunners(files) {
  const out = [];
  for (const [name, text] of files) {
    for (const m of text.matchAll(/^\s*runs-on:(.*)$/gm)) {
      if (!/^\s*(ubuntu|windows)-latest\s*$/.test(m[1])) {
        out.push(err(`${name}: runs-on:${m[1]}`, 'только стандартные бесплатные раннеры GitHub', 'runs-on: ubuntu-latest | windows-latest'));
      }
    }
  }
  return out;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const errors = [
    ...checkFeatures(JSON.parse(readFileSync('feature_list.json', 'utf8'))),
    ...checkRepo(readFileSync('.gitignore', 'utf8'), execFileSync('git', ['ls-files'], { encoding: 'utf8' }).split('\n').filter(Boolean)),
    ...checkRunners(readdirSync('.github/workflows').filter((f) => /\.ya?ml$/.test(f)).map((f) => [f, readFileSync(`.github/workflows/${f}`, 'utf8')])),
  ];
  if (errors.length) {
    console.error(errors.join('\n'));
    process.exit(1);
  }
  console.log('check-harness: OK');
}
