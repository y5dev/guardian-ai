// Строгий поиск названного в документе теста: общий для security-tests.test.mjs и audit.test.mjs.
// Не `*.test.mjs`: своих тестов здесь нет, они в security-tests.test.mjs.
export const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/**
 * Код без комментариев и содержимого строк той же длины (пробелы вместо них, кавычки на месте) и сами строки по месту
 * начала: имя теста в комментарии или внутри строки за тест не считается.
 * ponytail: лексер упрощённый (регулярные выражения JS — по символу перед `/`); ошибётся — тест «не найден», а не пропущен.
 */
export function mask(src, rust) {
  const out = src.split("");
  const strings = new Map();
  const blank = (from, to) => {
    for (let k = from; k < to; k++) if (out[k] !== "\n") out[k] = " ";
  };
  const text = (at, from, to) => {
    strings.set(at, src.slice(from, to));
    blank(from, to);
  };
  /** Конец шаблонной строки JS, открытой в `i`; вложенные `${…}` пропускаются целиком. */
  const template = (i) => {
    for (i++; i < src.length && src[i] !== "`"; i++) {
      if (src[i] === "\\") i++;
      else if (src.startsWith("${", i)) {
        for (let depth = 0; i < src.length; i++) {
          const quoted = /"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'/y;
          quoted.lastIndex = i;
          if (src[i] === "`") i = template(i);
          else if (quoted.test(src)) i = quoted.lastIndex - 1;
          else if (src[i] === "{") depth++;
          else if (src[i] === "}" && --depth === 0) break;
        }
      }
    }
    return i;
  };
  for (let i = 0; i < src.length; i++) {
    const rest = (re) => {
      re.lastIndex = i;
      return re.exec(src)?.[0];
    };
    let m;
    if (src.startsWith("//", i)) {
      const end = src.indexOf("\n", i);
      blank(i, end < 0 ? src.length : end);
      i = end < 0 ? src.length : end;
    } else if (src.startsWith("/*", i)) {
      const from = i;
      let depth = 0;
      do {
        if (src.startsWith("/*", i) && (rust || depth === 0)) (depth++, (i += 2));
        else if (src.startsWith("*/", i)) (depth--, (i += 2));
        else i++;
      } while (depth > 0 && i < src.length);
      blank(from, i--);
    } else if (rust && /[^\w]/.test(src[i - 1] ?? " ") && (m = rest(/b?r(#*)"[^]*?"\1/y))) {
      const q = m.indexOf('"');
      text(i, i + q + 1, i + m.lastIndexOf('"'));
      i += m.length - 1;
    } else if (rust ? (m = rest(/"(?:\\[^]|[^"\\])*"|'(?:\\[^']+|[^'\\])'/y)) : (m = rest(/"(?:\\[^]|[^"\\\n])*"|'(?:\\[^]|[^'\\\n])*'/y))) {
      text(i, i + 1, i + m.length - 1);
      i += m.length - 1;
    } else if (!rust && src[i] === "`") {
      const end = template(i);
      text(i, i + 1, end);
      i = end;
    } else if (!rust && src[i] === "/" && /(?:[(,=:[!&|?{};]|=>|\breturn)\s*$/.test(src.slice(Math.max(0, i - 40), i)) && (m = rest(/\/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n[])+\//y))) {
      blank(i, i + m.length);
      i += m.length - 1;
    }
  }
  return { code: out.join(""), strings };
}

/** Место парной закрывающей скобки для открывающей в `open`. */
export function closing(code, open) {
  let depth = 0;
  for (let i = open; i < code.length; i++) {
    if ("([{".includes(code[i])) depth++;
    else if (")]}".includes(code[i]) && --depth === 0) return i;
  }
  return code.length;
}

const ATTRS = String.raw`((?:#\[[^\]]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?`;
/** Атрибуты из участка кода; текст берётся из исходника: в замаскированном коде строк (`target_env`) нет. */
const attrs = (code, source, from = 0, length = code.length - from) =>
  [...code.slice(from, from + length).matchAll(/#!?\[[^\]]*\]/g)].map((m) => {
    const at = from + m.index;
    return source.slice(source.indexOf("[", at) + 1, at + m[0].length - 1).replace(/\s+/g, "");
  });
/** Условия сборки из атрибутов, кроме `test`. */
const conditions = (list) => list.filter((a) => /^cfg(_attr)?\(/.test(a) && a !== "cfg(test)");
const WINDOWS = /^cfg\((?:windows|all\(windows,target_env="msvc"\))\)$/;
/** Условия `#![cfg…]` файла. */
const fileConditions = (code, source) =>
  conditions([...code.matchAll(/#!\[[^\]]*\]/g)].flatMap((m) => attrs(code, source, m.index, m[0].length)));

/**
 * Условия на пути подключения файла к сборке: цепочка `mod x;` от `lib.rs` или `main.rs`, из `tests/` — только
 * верхний уровень. null — файл не собирается. `mod x;` внутри блока `{…}` не считается: там другой путь к файлу.
 */
function linked(file, readFile) {
  const [, src, rel] = file.match(/^((?:.*?\/)?src\/)(.+)\.rs$/) ?? [];
  if (!src) return /(?:^|\/)tests\/[^/]+\.rs$/.test(file) ? [] : null;
  if (rel === "lib" || rel === "main") return [];
  const parts = rel.replace(/\/mod$/, "").split("/");
  const name = parts.pop();
  const dir = parts.join("/");
  const out = [];
  let found = false;
  for (const parent of dir ? [`${src}${dir}.rs`, `${src}${dir}/mod.rs`] : [`${src}lib.rs`, `${src}main.rs`]) {
    const source = readFile(parent) ?? "";
    const { code } = mask(source, true);
    for (const m of code.matchAll(new RegExp(`${ATTRS}\\bmod ${esc(name)};`, "g"))) {
      const before = code.slice(0, m.index);
      if (before.split("{").length !== before.split("}").length) continue;
      const up = linked(parent, readFile);
      if (up === null) continue;
      found = true;
      out.push(...up, ...fileConditions(code, source), ...conditions(attrs(code, source, m.index, m[1].length)));
    }
  }
  return found ? out : null;
}

/** Где идёт тест Rust: "all", "windows" или null (нет, пропускается или не собирается в CI). */
function rustTest(file, source, name, readFile) {
  const chain = linked(file, readFile);
  if (chain === null) return null;
  const { code } = mask(source, true);
  const outer = [...chain, ...fileConditions(code, source)];
  const mods = [...code.matchAll(new RegExp(`${ATTRS}mod \\w+\\s*\\{`, "g"))].map((m) => ({
    from: m.index,
    to: closing(code, m.index + m[0].length - 1),
    when: conditions(attrs(code, source, m.index, m[1].length)),
  }));
  const found = [...code.matchAll(new RegExp(`${ATTRS}fn ${esc(name)}\\(`, "g"))].map((m) => {
    const own = attrs(code, source, m.index, m[1].length);
    if (!own.includes("test") || own.some((a) => /^ignore\b/.test(a))) return null;
    const when = [...outer, ...conditions(own), ...mods.filter((x) => x.from < m.index && m.index < x.to).flatMap((x) => x.when)];
    return when.length === 0 ? "all" : when.every((c) => WINDOWS.test(c)) ? "windows" : null;
  });
  return found.includes(null) ? null : (found[0] ?? null);
}

/**
 * Объявлен ли тест JavaScript и не выключен ли он сам или любой его `describe`. С `blocks` засчитывается и имя
 * `describe` — если внутри есть хотя бы один работающий тест.
 */
function jsTest(source, name, blocks) {
  const { code, strings } = mask(source, false);
  // Один `.only` выключает остальные тесты файла.
  if (/\b(?:it|test|describe|suite)(?:\.\w+)*\.only\b/.test(code)) return null;
  const calls = [...code.matchAll(/(?<![\w$.])(x(?:it|test|describe)|it|test|describe|suite)((?:\.\w+)*)\s*(?:<[^()]*(?:\([^()]*\)[^()]*)*>)?\(/g)].map((m) => {
    let open = m.index + m[0].length - 1;
    // `it.each(…)(имя, …)`: имя — во втором вызове.
    if (m[2] !== "") {
      const next = code.slice(closing(code, open) + 1).match(/^\s*\(/);
      if (next) open = closing(code, open) + next[0].length;
    }
    const to = closing(code, open);
    const args = code.slice(open, to);
    const block = /describe|suite/.test(m[1]);
    // Параметры вызова — до тела; у самого теста смотрим и тело: там бывает `t.skip()`.
    const own = block ? args.split(/=>|\bfunction\b/)[0] : args;
    // ponytail: `skip` и `todo` видны, только когда написаны в самом вызове. Из переменной (`it(имя, opts, …)`,
    // `{ ...opts }`) их не видно — такой тест засчитается, это смотрит ревью.
    const off = m[1].startsWith("x") || !["", ".each"].includes(m[2]) || /\b(?:skip|todo|only)\s*[:,}]|\.(?:skip|todo)\s*\(/.test(own);
    return { block, off, from: open, to, name: strings.get(open + 1 + args.slice(1).search(/\S/)) };
  });
  const inside = (c, d) => d.from < c.from && c.from < d.to;
  const alive = (c) => !c.off && !calls.some((d) => d.block && d.off && inside(c, d));
  const found = calls.filter((c) => (blocks || !c.block) && c.name === name);
  const live = found.filter((c) => alive(c) && (!c.block || calls.some((t) => !t.block && inside(t, c) && alive(t))));
  return found.length > 0 && live.length === found.length ? "all" : null;
}

/**
 * Где идёт названный тест: "all", "windows" или null — такого работающего теста нет.
 * ponytail: это поиск по тексту, а не разбор. Тесты из макросов (и отключающие их макросы), условную регистрацию в JS
 * и TS (`if (x) it(…)`, `const t = x ? it : it.skip`) и `ctx.skip()` он надёжно не ловит — такие правки видит ревью.
 */
export function runs(file, source, name, readFile, blocks = false) {
  if (!file.endsWith(".rs")) return jsTest(source, name, blocks);
  const where = rustTest(file, source, name, readFile);
  // Crate Tauri собирается и тестируется только на Windows (init.sh), условий в самих файлах нет.
  return where && file.startsWith("apps/desktop/src-tauri/") ? "windows" : where;
}
