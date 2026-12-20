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
// Перенос строки внутри команды (\ + перевод строки в Bash, ` + перевод строки в PowerShell) — та же команда:
// склеиваем до всех проверок, иначе `gh secret \⏎set` и `git push origin `⏎main` выглядят как две строки.
if (isShell) target = String(target).replace(tool === 'Bash' ? /\\\r?\n/g : /`\r?\n/g, ' ');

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

// 1a. Хранилища токена GitHub: ~/.git-credentials (git credential store) и папка настроек gh с hosts.yml (токен, если
//     не в keyring). Запрещён префикс и папка целиком, а не литеральный путь: глоб (~/.git-cred*, ~/.config/gh/h*)
//     иначе прошёл бы. Исключение — сам gh.exe в «GitHub CLI/». ponytail: глоб по короче (~/.g*) не виден — надёжная
//     защита на уровне ОС (keyring для токена gh, агент без доступа к профилю).
if (/\.git-cred|(?:^|\/)git\/credentials|\.config\/gh(?![\w.-])|GitHub CLI\/(?!gh(?:\.exe)?(?![\w.-]))|hosts\.y/i.test(checkedPaths)) {
  deny('Хранилища токена GitHub (.git-credentials, gh/hosts.yml) читать и трогать запрещено.');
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
  // 2e. GitHub API (УГ-16). Агенты работают с токеном владельца — это админ репо, поэтому через API можно не только
  //     смержить PR, но и снять защиту веток, удалить rulesets, добавить deploy-key или collaborator'а, поменять
  //     настройки и секреты. Правило — allowlist, а не список запретов:
  //     - `gh api` на запись (-f/-F/--field/--raw-field/--input, -X/--method не GET/HEAD, неизвестный флаг) — только к
  //       путям WRITE_ALLOW (то, что нужно по AGENTS.md); чтение — к любым путям;
  //     - любой токен вызова `gh api`, который shell раскроет (переменная, подстановка, glob, brace, splatting), — запрет:
  //       иначе хук не видит ни метод, ни путь. Подставляй литералы;
  //     - подкоманды gh — только из GH_ALLOW (allowlist); git credential — запрет;
  //     - GraphQL — только чтение литеральным запросом; curl/wget/Invoke-* — без записи в GitHub.
  // ponytail: программа из переменной (PowerShell `& $gh api …`) не видна — остаются защита веток и настройки на сервере.
  const raw = tool === 'Bash' ? (pathArgs(String(target), false) ?? String(target)) : String(target);
  const flat = raw.replace(/['"`\\]/g, '');
  // gh … api, в том числе с опциями между ними (PowerShell `gh --% api …`).
  // Регистр не важен: на Windows `GH api` и `Gh.exe api` запускают тот же gh.
  const GH_API_RE = /\bgh(?:\.exe)?(?:\s+-\S*)*\s+api\b/gi;
  const ghApiSeen = (flat.match(GH_API_RE) || []).length;
  const ghApi = ghApiSeen > 0;
  const OWNER_ONLY = 'Агенты работают с токеном владельца (админ репо): настройки, мерж и ключи — только владелец.';
  // Подкоманды gh — allowlist (T-0074). GH_ALLOW — единственный перечень разрешённого, на него ссылается AGENTS.md:
  // то, что используют AGENTS.md и команды цикла .claude/commands/loop/, плюс чтение CI и перезапуск упавшего прогона.
  // Всё остальное (secret, ssh-key, auth token, extension, release, repo delete, pr merge, неизвестное) — запрет.
  // Новая подкоманда — осознанная правка этого списка с тестом в sensitive-guard.test.js.
  // Форма строгая: `gh <группа> <действие> …` — группа и действие сразу после gh, флаги только после них
  // (`gh -R o/r secret set` хук не разбирает как gh: значение флага не отличить от группы — запрет).
  // gh api проверяется отдельно ниже (WRITE_ALLOW, GraphQL); gh auth status — без -t/--show-token (печатает токен).
  const GH_ALLOW = [
    'api',
    'auth status',
    'issue list', 'issue view', 'issue create', 'issue comment',
    'pr list', 'pr view', 'pr diff', 'pr checks', 'pr create', 'pr comment', 'pr edit',
    'project item-list', 'project item-add', 'project item-edit',
    'run list', 'run view', 'run watch', 'run rerun',
    'workflow list', 'workflow view',
  ];
  const GH_MSG =
    'gh: разрешены только подкоманды из GH_ALLOW в .claude/hooks/sensitive-guard.js (' + GH_ALLOW.join(', ') +
    ') в форме `gh <группа> <действие> [аргументы и флаги]`, без флагов между gh и подкомандой; gh auth status — ' +
    'без -t/--show-token. Новая подкоманда — правка GH_ALLOW с тестом и согласием владельца. ' + OWNER_ONLY;
  const ghWord = (t) => t.replace(/['"`\\]/g, '').replace(/\)+$/, '').toLowerCase(); // `$(gh pr list)` — без «)»
  // words — аргументы после gh (без кавычек и экранирования), до конца команды.
  const ghAllowed = (words) => {
    const [group, action] = words;
    if (group === undefined || (group === '--version' && words.length === 1)) return true;
    if (group === 'api') return true; // путь и метод — ниже
    if (!GH_ALLOW.includes(`${group} ${action}`)) return false;
    // gh auth status: только --hostname/-h <хост> и --active/-a — без -t/--show-token в любой форме (печатает токен).
    if (group === 'auth') {
      for (let k = 2; k < words.length; k++) {
        if (/^(?:-h|--hostname)$/.test(words[k])) k++;
        else if (!/^(?:--hostname=\S+|-a|--active)$/.test(words[k])) return false;
      }
    }
    return true;
  };
  // Имя программы, которое раскроет shell: gh вплотную к $ { } [ * ? ~ @ < > ( , ` (gh${IFS}secret, {gh,secret,set},
  // gh$x), $IFS, ANSI-C-коды $'\x67h' — хук не увидит настоящую команду. Агентам это не нужно — запрет.
  const bare = String(target).replace(/['"\\]/g, '');
  if (
    /(?:^|[\s(/;&|{,`!])gh(?:\.exe)?(?=[${}[\]*?~@<>(,`])/im.test(bare) ||
    /\$\{?IFS\b/.test(String(target)) ||
    (tool === 'Bash' && /\$'[^']*\\(?:x|u|U|[0-7])/.test(String(target)))
  ) {
    deny('gh, склеенный с подстановкой ($IFS, {…}, $x, $\'\\x…\'), запрещён: хук не видит настоящую команду. ' + OWNER_ONLY);
  }
  // Подсеть 1 — по токенам команды (разделители ; & | { и перевод строки — через tokenize).
  for (const seg of tokenize(String(target)) || []) {
    for (let i = 0; i < seg.length; i++) {
      const prog = seg[i].replace(/['"]/g, '');
      if (!/(?:^|[(/\\`{])gh(?:\.exe)?$/i.test(prog) && !/^gh(?:\.exe)?$/i.test(ghWord(seg[i]))) continue;
      if (!ghAllowed(seg.slice(i + 1).map(ghWord).filter(Boolean))) deny(GH_MSG);
    }
  }
  // Подсеть 2 — по тексту: gh внутри строки для sh -c / pwsh -c, которую токенизатор не разбирает. Слова — до конца
  // команды. Цена: упоминание «gh <не из списка>» в команде вне --body/-m (например, echo) — тоже запрет.
  for (const m of flat.matchAll(/(?:^|[\s(/;&|{!])gh(?:\.exe)?(?=[ \t]|$)/gim)) {
    const tail = flat.slice(m.index + m[0].length).split(/[\n;&|)]/)[0];
    if (!ghAllowed(tail.split(/[ \t]+/).filter(Boolean).map((w) => w.toLowerCase()))) deny(GH_MSG);
  }
  // git credential fill/approve и помощники git-credential-* выдают сохранённый токен GitHub (gh auth git-credential
  // уже вне GH_ALLOW). Любое слово credential в команде git — запрет (в том числе через алиас и credential.helper),
  // кроме чтения настройки `git config --get credential.<ключ>`. Алиасы git (alias.*) — запрет: `!…` исполняет shell.
  for (const line of flat.split(/[\n;&|]/)) {
    if (!/(?:^|[\s(/{!])git(?:\.exe)?\b|git-credential/i.test(line)) continue;
    const readHelper = /^\s*git(?:\.exe)?\s+config\s+(?:--(?:global|local|system)\s+)?--get(?:-all)?\s+credential\.[\w.-]+\s*$/i.test(line);
    if ((/credential/i.test(line) && !readHelper) || /\balias\./i.test(line)) {
      deny('git credential, git-credential-* и алиасы git (alias.*) запрещены: выдают сохранённый токен GitHub. ' + OWNER_ONLY);
    }
  }

  // Пути, куда агенту можно писать через gh api (AGENTS.md): комментарии issues/PR, sub-issues эпика и «blocked by» —
  // только POST; метки issue — POST (добавить) в labels и DELETE одной метки labels/<имя>. PUT (заменить все метки) и
  // DELETE labels (снять все) — нет. Всё остальное (защита веток, rulesets, keys, collaborators, PATCH репо, actions,
  // hooks, secrets, merge, git/contents) — нет.
  const ISSUE = String.raw`^\/?repos\/(?:y5dev\/guardian-ai|\{owner\}\/\{repo\})\/issues\/\d+\/`;
  const WRITE_ALLOW = [
    [new RegExp(ISSUE + '(?:comments|sub_issues|dependencies/blocked_by|labels)$', 'i'), /^post$/i],
    [new RegExp(ISSUE + String.raw`labels\/\w[\w-]*$`, 'i'), /^delete$/i],
  ];
  // Раскроет ли shell токен: вне кавычек — $ ` ( * ? [ ~ { } @, в "…" — $ и `, в '…' — ничего.
  // Из плейсхолдеров gh доверяется только repos/{owner}/{repo} (имена из remote без «/»); {branch} — имя ветки («5/merge»).
  const dynamic = (t) => {
    let q = null;
    for (const c of t.replace(/repos\/\{owner\}\/\{repo\}/g, 'repos/o/r')) {
      if (q === "'") {
        if (c === "'") q = null;
      } else if (q === '"') {
        if (c === '"') q = null;
        else if (c === '$' || c === '`') return true;
      } else if (c === "'" || c === '"') q = c;
      else if ('$`(*?[~{}@'.includes(c)) return true;
    }
    return false;
  };
  const unq = (t) => t.replace(/['"`\\]/g, '');
  // Разбор аргументов `gh api`: флаги gh со значением и без, слитные короткие (-iXPUT), --flag=value.
  const GH_NOVAL = /^(?:i|include|paginate|slurp|silent|verbose)$/;
  const GH_VAL = /^(?:X|method|H|header|f|raw-field|F|field|q|jq|t|template|input|hostname|cache|p|preview)$/;
  function ghApiVerdict(args) {
    let method = null;
    let fields = false;
    let input = false;
    let unknown = false;
    const pos = [];
    for (let k = 0; k < args.length; k++) {
      if (dynamic(args[k])) return 'dynamic';
      const v = unq(args[k]);
      if (!v.trim()) continue;
      const opt = (name, inline) => {
        let val = inline;
        if (val == null) {
          if (k + 1 < args.length && dynamic(args[k + 1])) unknown = true;
          val = unq(args[++k] ?? '');
        }
        if (name === 'X' || name === 'method') method = val;
        else if (/^(?:f|F|raw-field|field)$/.test(name)) fields = true;
        else if (name === 'input') input = true;
      };
      const long = /^--([\w-]+)(?:=([\s\S]*))?$/.exec(v);
      if (long) {
        if (GH_VAL.test(long[1])) opt(long[1], long[2]);
        else if (!GH_NOVAL.test(long[1]) || long[2] !== undefined) unknown = true;
      } else if (/^-[A-Za-z]/.test(v)) {
        for (let i = 1; i < v.length; i++) {
          if (GH_NOVAL.test(v[i])) continue;
          if (GH_VAL.test(v[i])) opt(v[i], v.slice(i + 1) || null);
          else unknown = true;
          break;
        }
      } else pos.push(v);
    }
    if (pos.length !== 1) unknown = true; // путь не один или его нет — разбор не сошёлся с gh, считаем записью
    const endpoint = pos.length === 1 ? pos[0] : null;
    if (endpoint && /^\/?graphql$/i.test(endpoint)) return 'graphql'; // ниже: только литеральный запрос на чтение
    const write = unknown || input || (method !== null ? !/^(?:get|head)$/i.test(method) : fields);
    const verb = method ?? 'POST'; // gh api с полями без -X — POST
    const allowed = endpoint && !unknown && WRITE_ALLOW.some(([path, verbs]) => path.test(endpoint) && verbs.test(verb));
    return !write || allowed ? 'ok' : 'write';
  }
  if (ghApi || /\bgh\b/i.test(flat)) {
    const segs = tokenize(String(target));
    let calls = 0;
    for (const seg of segs || []) {
      for (let i = 0; i + 1 < seg.length; i++) {
        // Имя программы: gh, gh.exe, путь к ним, а также с кавычками/экранированием (g\h, "gh").
        const prog = seg[i].replace(/['"]/g, '');
        if (!/(?:^|[(/\\`])gh(?:\.exe)?$/i.test(prog) && !/^gh(?:\.exe)?$/i.test(unq(seg[i]))) continue;
        if (unq(seg[i + 1]) !== 'api') continue;
        calls++;
        // PowerShell: \ — обычный символ, а токенизатор хука (Bash) считает его экранированием — границы не те.
        if (tool === 'PowerShell' && seg.slice(i + 2).some((t) => t.includes('\\'))) {
          deny('gh api в PowerShell с обратным слэшем в аргументах запрещён: хук не разберёт аргументы так же, как PowerShell.');
        }
        // xargs/eval/sh -c … перед gh подставляют аргументы, которых хук не видит.
        if (INTERP.test(' ' + seg.slice(0, i).join(' ') + ' ')) {
          deny('gh api через xargs/eval/интерпретатор запрещён: аргументы не видны хуку. ' + OWNER_ONLY);
        }
        const v = ghApiVerdict(seg.slice(i + 2));
        if (v === 'dynamic') {
          deny('gh api с переменной, подстановкой, glob или {…} в аргументах запрещён: хук не видит метод и путь. ' +
            'Подставь литералы.');
        }
        if (v === 'write') {
          deny('Запись через gh api разрешена только в комментарии и метки issues, sub_issues и dependencies/blocked_by ' +
            'репо y5dev/guardian-ai. Мерж PR, защита веток, rulesets, ключи, collaborators, настройки и секреты — ' +
            'только владелец. ' + OWNER_ONLY);
        }
      }
    }
    // Fail-closed по каждому вхождению: `gh … api` в команде больше, чем разобранных вызовов (незакрытая кавычка, $'…',
    // `gh --% api`, второй вызов в строке для sh -c / iex / node -e) — не проверить. Цена: упоминание «gh api» в
    // команде вне --body/-m (например, echo 'gh api') — тоже запрет.
    if (ghApi && (!segs || calls < ghApiSeen)) {
      deny('gh api, который хук не может разобрать (строка для интерпретатора, --%, незакрытая кавычка), запрещён.');
    }
  }

  // GraphQL по сети — только чтение одной формы: `gh api graphql -f query='<литерал>'` (+ `--jq '<литерал>'`,
  // --paginate): '…' не раскрывается ни Bash, ни PowerShell. Любая mutation и любая другая форма (файл, переменная,
  // подстановка) — запрет. Поля Project — `gh project item-edit`, связи issues — REST из WRITE_ALLOW.
  const net = ghApi || /\b(?:curl|wget|Invoke-RestMethod|Invoke-WebRequest|irm|iwr)\b/i.test(flat);
  const gql = net && /graphql/i.test(flat);
  const QUERY_LIT = /(?:^|\s)(?:-f|--raw-field)\s+query='[^']*'/;
  const gqlRest = raw.replace(QUERY_LIT, ' ').replace(/(?:^|\s)(?:--jq|-q)\s+'[^']*'/g, ' ');
  const gqlLiteral = QUERY_LIT.test(raw) && /^[\w\s./:=-]*$/.test(gqlRest);
  if ((net && /\bmutation\b/i.test(flat)) || (gql && !gqlLiteral)) {
    deny('GraphQL через API — только запрос на чтение литералом gh api graphql -f query=\'…\'. Мутации, запрос из ' +
      'файла или переменной запрещены. Project — gh project item-edit.');
  }
  // curl/wget/Invoke-*: к GitHub — только чтение и не к путям слияния; запись (тело или метод) в GitHub или на адрес из
  // переменной/подстановки — запрет: для GitHub есть gh с проверкой выше.
  const nonGh = net && !ghApi;
  const dynTok = outsideSingleQuotes(raw).replace(/"/g, '').split(/\s+/).some((t) => !/^-/.test(t) && dynamic(t));
  if (
    nonGh &&
    (/pulls\/\S*merge|\/merges\b/i.test(flat) ||
      ((dynTok || /github/i.test(flat)) &&
        (/(?:^|\s)(?:-[A-Za-z]*[dFTX]|--(?:data[\w-]*|json|form[\w-]*|upload-file|request|post-data|post-file|method))/.test(flat) ||
          /(?:^|\s)-(?:me\w*|body|infile)\b/i.test(flat))))
  ) {
    deny('curl/wget/Invoke-RestMethod: запись в GitHub и пути слияния запрещены — используй gh (проверяется хуком).');
  }
}

process.exit(0);
