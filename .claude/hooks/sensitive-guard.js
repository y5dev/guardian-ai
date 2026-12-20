#!/usr/bin/env node
// Guardian AI: sensitive-file guard + guardrails фабрики агентов (перенесено из «Портала Атланта»).
// Блокирует доступ к чувствительным путям и опасные команды автономного контура.
// Покрывает Bash И PowerShell (оба инструмента исполняют команды), а также
// Grep/Glob (утечка секретов через поиск по содержимому).

const fs = require('fs');

let input;
try {
  input = JSON.parse(fs.readFileSync(0, 'utf8'));
} catch {
  process.exit(0);
}

const tool = input.tool_name || '';
const ti = input.tool_input || {};

function emit(decision, reason) {
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: decision,
        permissionDecisionReason: reason,
      },
    })
  );
  process.exit(0);
}
const deny = (r) => emit('deny', r + ' (.claude/hooks/sensitive-guard.js)');
const ask = (r) => emit('ask', r + ' (.claude/hooks/sensitive-guard.js)');

const isShell = tool === 'Bash' || tool === 'PowerShell';

let target = '';
if (tool === 'Read' || tool === 'Edit' || tool === 'Write') {
  target = ti.file_path || '';
} else if (tool === 'NotebookEdit') {
  target = ti.notebook_path || ti.file_path || '';
} else if (isShell) {
  target = ti.command || '';
} else if (tool === 'Grep') {
  // pattern — regex по СОДЕРЖИМОМУ, его не проверяем (поиск строки ".env" в коде легитимен);
  // утечка возможна только через path/glob, указывающие на секретный файл.
  target = [ti.path, ti.glob].filter(Boolean).join(' ');
} else if (tool === 'Glob') {
  target = [ti.path, ti.pattern].filter(Boolean).join(' ');
} else {
  process.exit(0);
}

// Тело heredoc / here-string — текст, а не команды, только когда его читает команда-потребитель текста
// (git commit/tag/notes/merge, gh, glab, orca) и строка с оператором без >, $( и `: остаётся только эта строка.
// Всё остальное (cat <<EOF > файл, bash, присваивание here-string переменной…) проверяется целиком.
const TEXT_CMD = /^\s*(?:git(?:\s+-\S+(?:\s+\S+)?)*\s+(?:commit|tag|notes|merge)|gh(?![ \t]+api\b)|glab|orca)\b[^>`$;&|<()]*$/;
const INTERP = /\b(?:ba|z|da|k)?sh\b|\b(?:node|python3?|pwsh|powershell|perl|ruby|eval|source|xargs|iex|Invoke-Expression)\b|(?:^|\s)\.\s/;
const isText = (l) => TEXT_CMD.test(l) && !INTERP.test(l);
// Heredoc — только Bash, here-string @'…'@ — только PowerShell (в Bash @'…' — обычная кавычка до первого ').
const stripHeredoc = (c) =>
  c.replace(/^([^\n]*?)<<-?\s*(['"])(\w+)\2([^\n]*)\n[\s\S]*?\n[ \t]*\3[ \t]*(?=\n|$)/gm, (m, a, _q, _t, b) =>
    isText(a + b) ? a + b : m
  );
const stripHereString = (c) =>
  c.replace(/^([^\n]*?)@'[ \t]*\n[\s\S]*?\n'@([^\n]*)/gm, (m, a, b) => (isText(a + b) ? a + "''" + b : m));
// PowerShell считает кавычками и типографские ‘ ’ ‚ ‛ “ ” „ (в том числе в терминаторе here-string ’@) —
// с ними границы литералов не угадать: ничего не вырезаем, команда проверяется целиком.
const psStrip = tool === 'PowerShell' && !/[\u2018-\u201E]/.test(String(target));
if (tool === 'Bash') target = stripHeredoc(String(target));
if (psStrip) target = stripHereString(String(target));

// PowerShell проверяется целиком, но текст --body/--subject/--title/-m … у orca orchestration, gh, glab, git commit/tag —
// сообщение, не команда: в нём легитимно встречаются push/main/.env. Вырезаем литералы '…' и "…" без $ и ` (подстановок)
// в пределах той же команды (до ; | &), остальное остаётся в проверке.
const MSG_TEXT =
  /((?:^|[;|&])[ \t]*(?:orca\s+orchestration|gh|glab|git\s+(?:commit|tag))\b[^\n;|&]*?\s(?:--(?:body|subject|question|note|title|description|message)|-m)\s+)(?:'(?:[^']|'')+'|"[^"$`]+")/gm;
if (psStrip) {
  let prev;
  do {
    prev = target;
    target = String(target).replace(MSG_TEXT, "$1''");
  } while (target !== prev);
}

const normalized = String(target).replace(/\\/g, '/');

// Для команд проверяем не всю строку, а только аргументы, которые могут быть путями:
// без текста сообщений (--body/--description/-m …) и без шаблона поиска grep/rg/git grep.
// Токен выбрасывается, только если в нём нет подстановки $( ` и перенаправлений < >, иначе он проверяется.
// Текстовые флаги — только у команд, где их значение заведомо текст (git commit/tag/…, glab, gh, orca).
const MSG_FLAGS = /^(--body|--subject|--question|--note|--description|--title|--message|-m)$/;
const MSG_CMDS = /^(glab|gh|orca|git (commit|tag|merge|stash|notes))$/;
const GREP_ARG_OPTS = /^(-[ABCmgtTMdD]|--(glob|type|max-count|context|after-context|before-context))$/;
// '…' верхнего уровня в Bash — литерал без подстановок и перенаправлений: текст --body 'размер <200 МБ' — данные.
// Внутри "…" одинарная кавычка — обычный символ, поэтому снимаем только '…' вне двойных кавычек.
function outsideSingleQuotes(t) {
  let out = '';
  let q = null;
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q === "'") {
      if (c === "'") q = null;
    } else if (q === '"') {
      if (c === '\\' && i + 1 < t.length) out += c + t[++i];
      else {
        if (c === '"') q = null;
        out += c;
      }
    } else if (c === '\\' && i + 1 < t.length) out += c + t[++i];
    else if (c === "'") q = "'";
    else {
      if (c === '"') q = '"';
      out += c;
    }
  }
  return out;
}
const isData = (t) => !/\$\(|`|[<>]/.test(outsideSingleQuotes(t));

// Код `node -e` / `python -c`: проверяются код вне строковых литералов и литералы без пробелов (пути вроде '.env').
// Литералы с пробелами — текст (шаблоны тикетов, сообщения), если код не запускает процессы.
// ponytail: эвристика, не разбор JS/Python; скрипт из файла хук не видит вовсе — правило «скрипты файлом» в CLAUDE.md.
const INLINE_CMD = /^(node|python3?|py)(\.exe)?$/;
const INLINE_FLAG = /^(-e|-p|--eval|--print|-c)$/;
function inlineCode(tok) {
  const m = /^(['"])([\s\S]*)\1$/.exec(tok);
  const src = !m ? tok : m[1] === '"' ? m[2].replace(/\\(["\\$`])/g, '$1') : m[2];
  const spawns = /child_process|exec(?:Sync|File)?\s*\(|spawn|subprocess|os\.(?:system|popen)/.test(src);
  const lits = [];
  const code = src.replace(/'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\]|\\.)*`/g, (l) => {
    if (spawns || !/\s/.test(l)) lits.push(l);
    return "''";
  });
  return [code, ...lits].join(' ');
}

function tokenize(cmd) {
  // Грубый shell-токенизатор: кавычки группируют, ; & | и перевод строки разделяют команды.
  // Обратный слэш сохраняется в токене (Windows-пути), но экранирует следующий символ.
  // Незакрытая кавычка — null: проверяется вся строка.
  const segs = [[]];
  let tok = null;
  let q = null;
  const end = () => {
    if (tok !== null) segs[segs.length - 1].push(tok);
    tok = null;
  };
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i];
    if (c === '\\' && q !== "'" && i + 1 < cmd.length) {
      tok = (tok || '') + c + cmd[++i];
      continue;
    }
    if (q) {
      if (c === q) q = null;
      tok += c;
      continue;
    }
    if (c === '"' || c === "'") {
      q = c;
      tok = (tok || '') + c;
    } else if (/[;&|\n]/.test(c)) {
      end();
      if (segs[segs.length - 1].length) segs.push([]);
    } else if (/\s/.test(c)) end();
    else tok = (tok || '') + c;
  }
  end();
  // $'…' (ANSI-C: \' внутри не закрывает кавычку) токенизатор не понимает — тоже вся строка.
  return q || cmd.includes("$'") ? null : segs;
}

function pathArgs(cmd, forPaths) {
  const segs = tokenize(cmd);
  if (!segs) return null;
  const kept = [];
  for (const seg of segs) {
    kept.push('\n');
    let i = 0;
    while (i < seg.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(seg[i])) kept.push(seg[i++]);
    const git = seg[i] === 'git';
    if (git) {
      // git [-C dir] [-c k=v] grep … — опции git до подкоманды остаются в проверке.
      kept.push(seg[i++]);
      while (i < seg.length && seg[i].startsWith('-')) kept.push(...seg.slice(i, (i += /^-[Cc]$/.test(seg[i]) ? 2 : 1)));
    }
    const rest = seg.slice(i);
    const msg = MSG_CMDS.test((git ? 'git ' : '') + (rest[0] || ''));
    const grep = /^(grep|egrep|fgrep|rg)$/.test(rest[0] || '');
    // С -e/--regexp или -f/--file (шаблоны из файла) позиционного шаблона нет — все позиционные проверяются.
    let patternDone = grep && rest.some((t) => /^(-e|--regexp|--file)(=|$)|^-e.|^-[A-Za-z]*f/.test(t));
    for (let k = 0; k < rest.length; k++) {
      const t = rest[k];
      if (forPaths && INLINE_CMD.test(rest[0]) && INLINE_FLAG.test(t) && k + 1 < rest.length) {
        // $(…) и `…` в коде раскрывает сам Bash до запуска node/python — такой токен проверяется целиком.
        const code = rest[++k];
        kept.push(t, isData(code) ? inlineCode(code) : code);
        continue;
      }
      if (((msg && MSG_FLAGS.test(t)) || (grep && /^(-e|--regexp)$/.test(t))) && k + 1 < rest.length && isData(rest[k + 1])) {
        kept.push(t);
        k++;
        continue;
      }
      if (grep && k > 0) {
        if (/^(--regexp=|-e.)/.test(t) && isData(t)) continue;
        if (GREP_ARG_OPTS.test(t)) {
          kept.push(t, rest[k + 1] || '');
          k++;
          continue;
        }
        if (!t.startsWith('-') && !patternDone) {
          patternDone = true;
          if (isData(t)) continue;
        }
      }
      kept.push(t);
    }
  }
  return kept.join(' ');
}

// PowerShell вычисляет (…), $…, @(…) и внутри аргументов — там проверяется вся строка.
// Пути — без прозы в литералах node -e / python -c; guardrails команд (push, deploy) — с полным кодом.
const bashArgs = (forPaths) => pathArgs(String(target), forPaths)?.replace(/\\/g, '/') ?? normalized;
const checked = tool === 'Bash' ? bashArgs(false) : normalized;
// PowerShell: только код в '…' (без подстановок) сразу после node -e / python -c.
const PS_INLINE = /((?:^|[;|&])[ \t]*(?:node|python3?|py)(?:\.exe)?[ \t]+(?:-e|-p|--eval|--print|-c)[ \t]+)'((?:[^']|'')*)'/gm;
const psPaths = () =>
  String(target)
    .replace(PS_INLINE, (_m, a, body) => a + inlineCode("'" + body.replace(/''/g, "'") + "'"))
    .replace(/\\/g, '/');
const checkedPaths =
  tool === 'Bash' ? bashArgs(true) : psStrip ? psPaths() : normalized;

// 1. Чувствительные пути (любой инструмент: чтение, запись, команды, поиск).
//    Шаблоны .env.example / .env.test.example / .env.sample / .dev.vars.example — не секреты.
const denyRe =
  /(^|[^A-Za-z0-9._-])(\.env(?![A-Za-z0-9._-]*\.(?:example|sample)(?![A-Za-z0-9._-]))[A-Za-z0-9._-]*|\.dev\.vars(?!\.example(?![A-Za-z0-9._-]))|secrets\/|[A-Za-z0-9._-]*\.(?:pfx|p12|pem|snk)(?![A-Za-z0-9._-]))/i; // i: файловая система Windows регистронезависима
if (denyRe.test(checkedPaths)) {
  deny(
    'Blocked by sensitive-file guard. AGENTS.md forbids touching .env*, .dev.vars, secrets/, ' +
      'ключи и сертификаты (*.pfx, *.p12, *.pem, *.snk).'
  );
}

// 1b. doc/ — локальная стратегия владельца: читать можно, писать и цитировать в публичный репо — нет.
if ((tool === 'Edit' || tool === 'Write' || tool === 'NotebookEdit') && /(^|\/)doc\//i.test(normalized)) {
  deny('Запись в doc/ запрещена: это локальная стратегия владельца, её правит человек. Документация репо — docs/.');
}

// 2. Guardrails по командам автономного контура (Bash и PowerShell).
if (isShell) {
  const cmd = tool === 'Bash' ? checked : normalized.replace(/[;&|]+/g, '\n'); // Bash: без текста -m/--body и шаблонов grep
  // 2a. Push в main/master в любой форме (флаги, refspec, `git -c ... push`).
  //     Цель распознаётся как полный ref-компонент, чтобы не блокировать ветки вида feature/main-menu.
  if (/git\b[^\n]*\bpush\b[^\n]*(?:[\s:+]|refs\/heads\/)(main|master)(?![\w./-])/.test(cmd)) {
    deny('Push в main/master запрещён. Только ветка + PR (gh pr create --base <develop, если есть, иначе main>).');
  }
  // 2a-ter. Force-push в develop (--force/-f/--force-with-lease/+ref). Своя ветка после rebase — можно только с --force-with-lease.
  if (
    /git\b[^\n]*\bpush\b[^\n]*(?:--force\S*|\s-f\b|\s\+\S)[^\n]*(?:[\s:+]|refs\/heads\/)develop(?:\s|$)/.test(cmd) ||
    /git\b[^\n]*\bpush\b[^\n]*(?:[\s:]|refs\/heads\/)\+(?:refs\/heads\/)?develop(?:\s|$)/.test(cmd)
  ) {
    deny('Force-push в develop запрещён. --force-with-lease разрешён только для своей feature-ветки.');
  }
  // 2a-quater. Голый --force (без -with-lease) вообще не нужен: после rebase есть --force-with-lease.
  if (/git\b[^\n]*\bpush\b[^\n]*(?:--force(?:\s|$)|\s-f(?:\s|$))/.test(cmd)) {
    deny('git push --force запрещён. После rebase своей ветки — git push --force-with-lease origin <ветка>.');
  }
  // 2b. git push --all/--mirror пушит все локальные ветки (включая main/master).
  if (/git\b[^\n]*\bpush\b[^\n]*--(all|mirror)\b/.test(cmd)) {
    deny('git push --all/--mirror запрещён (пушит main/master). Только именованные feature-ветки.');
  }
  // 2c. doc/ не попадает в git ни в каком виде: git add -f / --force мимо .gitignore.
  if (/git\b[^\n]*\badd\b[^\n]*(?:\s-f\b|\s-[A-Za-z]*f[A-Za-z]*\b|--force\b)[^\n]*(?:^|[\s/])doc(?:\/|\s|$)/i.test(cmd)) {
    deny('doc/ — локальная стратегия, коммитить её нельзя (в .gitignore). Не добавляй doc/ через git add -f.');
  }
  // 2d. Мерж PR в обход проверок.
  if (/gh\s+pr\s+merge\b[^\n]*--admin\b/.test(cmd)) {
    deny('gh pr merge --admin обходит защиту ветки. Мерж — только после зелёного CI и ревью безопасности.');
  }
  // 2e. Мерж и запись в ветки через API мимо `gh pr merge` и guardrails push (УГ-16). Fail-closed: если в команде есть
  //     путь API к слиянию или содержимому веток (repos/… с merge, /git/, /contents или %-кодированием), разрешено только
  //     чтение через `gh api` с флагами из списка ниже (-X/--method — только GET/HEAD). Любой другой флаг (-f/-F/--input —
  //     неявный POST, слитные -iX…), curl, Invoke-RestMethod — запрет. Проверяется вся команда, а не строка: перенос
  //     (\, `) или многострочный литерал не разрывают проверку; heredoc у `gh api` не снимается (TEXT_CMD).
  //     Кавычки и экранирование (' " ` \) снимаются до проверки: в shell они склеивают токены (""-XPUT, me''rge).
  //     Чтение разрешено, только если каждый токен — из «скучных» символов: без $ @ ` ( * ? [ ~ и фигурных скобок,
  //     кроме плейсхолдеров gh {owner}/{repo}/{branch} (переменные, подстановки, splatting, glob, brace-раскрытие
  //     {a,b}/{a..b} делают флаги и путь невидимыми); xargs/eval — запрет.
  // ponytail: путь из переменной (gh api -X PUT "$url") не виден — остаются правило AGENTS.md и защита веток на сервере.
  const raw = tool === 'Bash' ? (pathArgs(String(target), false) ?? String(target)) : String(target);
  const flat = raw.replace(/['"`\\]/g, '');
  // Плейсхолдеры gh — только repos/{owner}/{repo} (имена из remote без «/»); {branch} — имя ветки, может быть «5/merge».
  const noPh = (t) => t.replace(/repos\/\{owner\}\/\{repo\}/g, 'repos/o/r');
  const ghApi = /\bgh(?:\.exe)?\s+api\b/.test(flat);
  if (/(?:repos|repositories)\/\S*(?:merge|\/git\/|\/contents|%|[{*?[~])|pulls\/\S*merge|\/merges\b/i.test(noPh(flat))) {
    const READ_FLAG = /^(?:-[iqtH]|--(?:include|jq|template|header|paginate|slurp|silent|verbose|hostname|cache))(?:=|$)/;
    const toks = flat.split(/\s+/).filter(Boolean);
    const readOnly =
      ghApi &&
      !/`/.test(raw) &&
      !INTERP.test(flat) &&
      toks.every((t, k) => {
        if (!/^(?:[\w./:=&%,+-]+|[;&|]+)$/.test(noPh(t))) return false;
        if (!/^-./.test(t)) return true;
        const m = /^(?:-X|--method)(?:=?(.+))?$/.exec(t);
        if (m) return /^(?:get|head)$/i.test(m[1] ?? toks[k + 1] ?? '');
        return READ_FLAG.test(t);
      });
    if (!readOnly) {
      deny('Мерж PR и запись в ветки через API (…/pulls/<n>/merge, /merges, /git/, /contents) запрещены: ' +
        'только чтение через gh api. Мерж — владелец после зелёного CI и ревью безопасности.');
    }
  }
  // GraphQL по сети — только чтение одной формы: `gh api graphql -f query='<литерал>'` (+ `--jq '<литерал>'`,
  // --paginate): '…' не раскрывается ни Bash, ни PowerShell. Любая mutation (mergePullRequest, createCommitOnBranch,
  // updateRef…) и любая другая форма (файл, переменная, подстановка, glob, brace) — запрет. gh api --input запрещён
  // вообще (тело не видно); запись (-f/-F/-X) через gh api — только если ни один позиционный токен не динамический
  // (иначе endpoint может оказаться graphql). Project — `gh project item-edit`, связи issues — REST (AGENTS.md).
  const net = ghApi || /\b(?:curl|wget|Invoke-RestMethod|Invoke-WebRequest|irm|iwr)\b/i.test(flat);
  const gql = net && /graphql/i.test(flat);
  const QUERY_LIT = /(?:^|\s)(?:-f|--raw-field)\s+query='[^']*'/;
  const gqlRest = raw.replace(QUERY_LIT, ' ').replace(/(?:^|\s)(?:--jq|-q)\s+'[^']*'/g, ' ');
  const gqlLiteral = QUERY_LIT.test(raw) && /^[\w\s./:=-]*$/.test(gqlRest);
  const loose = outsideSingleQuotes(raw).replace(/"/g, ''); // '…' не раскрывается — динамику ищем вне них
  const dynTok = loose.split(/\s+/).some((t) => !/^-/.test(t) && /[`$@(*?[~{}]/.test(noPh(t)));
  if (
    (net && /\bmutation\b/i.test(flat)) ||
    (ghApi && /(?:^|\s)--input\b/.test(flat)) ||
    (gql && !gqlLiteral) ||
    (ghApi && dynTok && /(?:^|\s)(?:-[A-Za-z]*[fFX]|--(?:field|raw-field|method))/.test(flat)) ||
    // curl/wget/Invoke-*: запись (тело или метод) в GitHub или на адрес из переменной/подстановки — только через gh.
    (net && !ghApi && (dynTok || /github/i.test(flat)) &&
      (/(?:^|\s)(?:-[A-Za-z]*[dFTX]|--(?:data[\w-]*|json|form[\w-]*|upload-file|request|post-data|post-file|method))/.test(flat) ||
        /(?:^|\s)-(?:me\w*|body|infile)\b/i.test(flat)))
  ) {
    deny('GraphQL-мутации через API и запрос из файла/переменной запрещены (слияние и запись в ветки мимо правил). ' +
      'Project — gh project item-edit, связи issues — REST из AGENTS.md.');
  }
}

process.exit(0);
