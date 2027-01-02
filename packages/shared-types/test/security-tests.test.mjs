// Таблица «угроза – тест» (docs/SECURITY_TESTS.md): у каждой угрозы модели есть строка, названные тесты существуют.
// Лежит здесь, а не рядом с документом: `npm test` этого пакета уже входит в init.sh.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const read = (f) => readFileSync(join(root, f), "utf8");
const MODEL = read("docs/THREAT_MODEL.md");
const TABLE = read("docs/SECURITY_TESTS.md");

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** Номера угроз: строки сводной таблицы и заголовки разделов модели. */
const threats = (model) => [...new Set([...model.matchAll(/^(?:\| |### )(УГ-\d+)(?!\d)/gm)].map((m) => m[1]))];

/**
 * Код без комментариев и содержимого строк той же длины (пробелы вместо них, кавычки на месте) и сами строки по месту
 * начала: имя теста в комментарии или внутри строки за тест не считается.
 * ponytail: лексер упрощённый (регулярные выражения JS — по символу перед `/`); ошибётся — тест «не найден», а не пропущен.
 */
function mask(src, rust) {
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
function closing(code, open) {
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

/** Объявлен ли тест JavaScript и не выключен ли он сам или любой его `describe`. */
function jsTest(source, name) {
  const { code, strings } = mask(source, false);
  // Один `.only` выключает остальные тесты файла.
  if (/\b(?:it|test|describe|suite)(?:\.\w+)*\.only\b/.test(code)) return null;
  const calls = [...code.matchAll(/(?<![\w$.])(it|test|describe|suite)((?:\.\w+)*)\s*(?:<[^()]*(?:\([^()]*\)[^()]*)*>)?\(/g)].map((m) => {
    let open = m.index + m[0].length - 1;
    // `it.each(…)(имя, …)`: имя — во втором вызове.
    if (m[2] !== "") {
      const next = code.slice(closing(code, open) + 1).match(/^\s*\(/);
      if (next) open = closing(code, open) + next[0].length;
    }
    const to = closing(code, open);
    const args = code.slice(open, to);
    const block = m[1] === "describe" || m[1] === "suite";
    // Параметры вызова — до тела; у самого теста смотрим и тело: там бывает `t.skip()`.
    const own = block ? args.split(/=>|\bfunction\b/)[0] : args;
    const off = !["", ".each"].includes(m[2]) || /\b(?:skip|todo|only)\s*[:,}]|\.(?:skip|todo)\s*\(/.test(own);
    return { block, off, from: open, to, name: strings.get(open + 1 + args.slice(1).search(/\S/)) };
  });
  const found = calls.filter((c) => !c.block && c.name === name);
  const live = found.filter((c) => !c.off && !calls.some((d) => d.block && d.off && d.from < c.from && c.from < d.to));
  return found.length > 0 && live.length === found.length ? "all" : null;
}

/**
 * Где идёт названный тест: "all", "windows" или null — такого работающего теста нет.
 * ponytail: это поиск по тексту, а не разбор. Тесты из макросов (и отключающие их макросы), условную регистрацию в JS
 * и TS (`if (x) it(…)`, `const t = x ? it : it.skip`) и `ctx.skip()` он надёжно не ловит — такие правки видит ревью.
 */
function runs(file, source, name, readFile) {
  if (!file.endsWith(".rs")) return jsTest(source, name);
  const where = rustTest(file, source, name, readFile);
  // Crate Tauri собирается и тестируется только на Windows (init.sh), условий в самих файлах нет.
  return where && file.startsWith("apps/desktop/src-tauri/") ? "windows" : where;
}

/** Ошибки таблицы; пустой список — всё в порядке. */
function problems(model, table, readFile = read) {
  const out = [];
  const file = (f) => {
    try {
      return readFile(f);
    } catch {
      return null;
    }
  };
  const empty = (c) => c === "" || c === "—";
  const rows = new Map();
  for (const line of table.split(/\r?\n/).filter((l) => /^\| *УГ-/.test(l))) {
    const cells = line.split("|").slice(1, -1).map((c) => c.trim());
    if (cells.length !== 5) out.push(`${cells[0]}: столбцов ${cells.length}, а не 5`);
    if (rows.has(cells[0])) out.push(`${cells[0]}: вторая строка`);
    rows.set(cells[0], cells);
  }
  const ids = threats(model);
  for (const id of ids) if (!rows.has(id)) out.push(`${id}: нет строки`);
  for (const [id, [, what = "", checks = "", status, gap = ""]] of rows) {
    if (!ids.includes(id)) out.push(`${id}: нет в модели угроз`);
    if (empty(what)) out.push(`${id}: не сказано, что проверяется`);
    if (!["покрыто", "частично", "нет"].includes(status)) out.push(`${id}: итог «${status}»`);
    else if (status !== "нет" && empty(checks)) out.push(`${id}: нет ни теста, ни ручной проверки`);
    else if (status !== "покрыто" && empty(gap)) out.push(`${id}: нет причины`);
    else if (status === "покрыто" && !empty(gap)) out.push(`${id}: «покрыто», но чего-то не хватает`);
    for (const item of empty(checks) ? [] : checks.split("<br>")) {
      const manual = item.match(/^Вручную: \[(S\d+)\]\(([\w./-]+)\)$/);
      if (manual) {
        if (!new RegExp(`^### ${manual[1]}\\. `, "m").test(file(`docs/${manual[2]}`) ?? "")) out.push(`${id}: нет сценария ${manual[1]}`);
        continue;
      }
      const auto = item.match(/^`([^`]+)`( \(Windows\))?: (`[^`]+`(?:, `[^`]+`)*)$/);
      if (!auto) {
        out.push(`${id}: не по формату: ${item}`);
        continue;
      }
      const source = file(auto[1]);
      if (source === null) {
        out.push(`${id}: нет файла ${auto[1]}`);
        continue;
      }
      for (const [, name] of auto[3].matchAll(/`([^`]+)`/g)) {
        const where = runs(auto[1], source, name, file);
        if (where === null) out.push(`${id}: в ${auto[1]} нет работающего теста «${name}»`);
        else if ((where === "windows") !== Boolean(auto[2]))
          out.push(`${id}: «${name}» ${where === "windows" ? "идёт только на Windows, нужна" : "идёт везде, не нужна"} пометка (Windows)`);
      }
    }
  }
  return out;
}

test("у каждой угрозы модели есть строка, названные файлы и тесты существуют", () => {
  assert.ok(threats(MODEL).length >= 21);
  const found = problems(MODEL, TABLE);
  assert.ok(found.length === 0, `Исправьте таблицу docs/SECURITY_TESTS.md:\n${found.join("\n")}`);
});

test("проверка ловит пропавшую строку, тест, файл, сценарий и причину", () => {
  const model = "| УГ-01 | x |\n### УГ-01. X\n### УГ-02. Y\n";
  const files = {
    "tests/a.rs": "#[test]\nfn one() {}\n#[test]\n#[ignore]\nfn skipped() {}\n// #[test]\n// fn commented() {}\nfn helper() {}\n",
    "b.ts": 'it("два", () => {});\nit.skip("пропуск", () => {});\nit.each(Object.entries(X))("%s — три", () => {});\n// it("старый", () => {});\n',
    "docs/LAB.md": "### S1. Сценарий\n",
  };
  const readFile = (f) => files[f] ?? assert.fail(f);
  const row = (id, checks, status = "покрыто", gap = "—") => `| ${id} | что | ${checks} | ${status} | ${gap} |\n`;
  const one = row("УГ-01", "`tests/a.rs`: `one`<br>`b.ts`: `два`, `%s — три`<br>Вручную: [S1](LAB.md)");
  const two = row("УГ-02", "—", "нет", "#46");
  assert.deepEqual(problems(model, one + two, readFile), []);

  for (const [what, table] of [
    ["УГ-02: нет строки", one],
    ["УГ-01: вторая строка", one + one + two],
    ["УГ-03: нет в модели", one + two + row("УГ-03", "`tests/a.rs`: `one`")],
    ["УГ-01: в tests/a.rs нет работающего теста", row("УГ-01", "`tests/a.rs`: `other`") + two],
    ["УГ-01: в tests/a.rs нет работающего теста", row("УГ-01", "`tests/a.rs`: `skipped`") + two],
    ["УГ-01: в tests/a.rs нет работающего теста", row("УГ-01", "`tests/a.rs`: `commented`") + two],
    ["УГ-01: в tests/a.rs нет работающего теста", row("УГ-01", "`tests/a.rs`: `helper`") + two],
    ["УГ-01: в b.ts нет работающего теста", row("УГ-01", "`b.ts`: `пропуск`") + two],
    ["УГ-01: в b.ts нет работающего теста", row("УГ-01", "`b.ts`: `старый`") + two],
    ["УГ-01: нет файла", row("УГ-01", "`c.rs`: `one`") + two],
    ["УГ-01: нет сценария", row("УГ-01", "Вручную: [S2](LAB.md)") + two],
    ["УГ-01: не по формату", row("УГ-01", "`a.rs`") + two],
    ["УГ-01: нет ни теста", row("УГ-01", "—") + two],
    ["УГ-02: нет причины", one + row("УГ-02", "—", "нет")],
    ["УГ-02: нет причины", one + row("УГ-02", "`tests/a.rs`: `one`", "частично")],
    ["УГ-02: итог", one + row("УГ-02", "`tests/a.rs`: `one`", "да")],
  ]) {
    const got = problems(model, table, readFile);
    assert.ok(got.length === 1 && got[0].startsWith(what), `${what}: ${JSON.stringify(got)}`);
  }
});

test("выключенный, условный, закомментированный и упомянутый в строке тест не засчитывается", () => {
  const rs = (source, file = "x/tests/a.rs", others = {}) => runs(file, source, "one", (f) => others[f] ?? null);
  const T = "#[test]\nfn one() {}\n";
  for (const [want, source] of [
    ["all", T],
    ["all", `#[cfg(test)]\nmod tests {\n${T}}\n`],
    ["all", `#[cfg(unix)]\nmod other {}\nconst Q: char = '"'; // "\n${T}`],
    ["windows", `#![cfg(windows)]\n${T}`],
    ["windows", `#![cfg(all(windows, target_env = "msvc"))]\n${T}`],
    ["windows", `#[cfg(windows)]\n${T}`],
    ["windows", `#[test]\n#[cfg(windows)]\nfn one() {}`],
    ["windows", `#[cfg(test)]\nmod tests {\n#[cfg(windows)]\nmod inner {\n${T}}\n}\n`],
    [null, `#[cfg(unix)]\n${T}`],
    [null, `#[test]\n#[cfg(unix)]\nfn one() {}`],
    [null, `#![cfg(unix)]\n${T}`],
    [null, `#![cfg(any())]\n${T}`],
    [null, `#[cfg(feature = "lab")]\nmod tests {\n${T}}\n`],
    [null, `#[ignore = "причина"]\n${T}`],
    [null, `#[cfg_attr(windows, ignore)]\n${T}`],
    [null, `#[test]\n#[cfg_attr(windows, ignore)]\nfn one() {}`],
    [null, `/* ${T} */`],
    [null, `/* /* */ ${T} */`],
    [null, `fn x() {} // #[test] fn one() {}\n`],
    [null, `const S: &str = "${T}";`],
    [null, `const S: &str = r#"" ${T}"#;`],
    [null, "fn one() {}"],
  ])
    assert.equal(rs(source), want, source);
  assert.equal(rs(T, "x/src/a.rs", { "x/src/lib.rs": "#[cfg(windows)]\npub mod a;\n" }), "windows");
  assert.equal(rs(T, "x/src/a.rs", { "x/src/lib.rs": "#[cfg(unix)]\nmod a;\n" }), null);
  assert.equal(rs(T, "apps/desktop/src-tauri/tests/a.rs"), "windows");
  for (const [want, file, others] of [
    ["all", "x/src/lib.rs", {}],
    ["all", "x/src/a.rs", { "x/src/main.rs": "mod a;\n" }],
    ["all", "x/src/a/b.rs", { "x/src/lib.rs": "pub(crate) mod a;", "x/src/a.rs": "mod b;" }],
    ["all", "x/src/a/mod.rs", { "x/src/lib.rs": "mod a;" }],
    ["windows", "x/src/a/b.rs", { "x/src/lib.rs": "#[cfg(windows)]\nmod a;", "x/src/a/mod.rs": "mod b;" }],
    ["windows", "x/src/a.rs", { "x/src/lib.rs": '#[cfg(all(windows, target_env = "msvc"))]\nmod a;' }],
    [null, "x/src/a.rs", {}],
    [null, "x/src/a.rs", { "x/src/lib.rs": "// mod a;\nmod ab;" }],
    [null, "x/src/a.rs", { "x/src/lib.rs": "#[cfg(any())]\nmod other {\n    mod a;\n}" }],
    [null, "x/src/a.rs", { "x/src/lib.rs": "#![cfg(unix)]\nmod a;" }],
    [null, "x/src/a/b.rs", { "x/src/a.rs": "mod b;" }],
    [null, "x/src/a/b.rs", { "x/src/lib.rs": "#[cfg(unix)]\nmod a;", "x/src/a.rs": "mod b;" }],
    [null, "x/src/bin/a.rs", {}],
    [null, "x/tests/sub/a.rs", {}],
    [null, "x/benches/a.rs", {}],
    [null, "x/src/a.rs", { "x/src/lib.rs": '#[cfg(all(windows, target_env = "gnu"))]\nmod a;' }],
  ])
    assert.equal(rs(T, file, others), want, `${file} ${JSON.stringify(others)}`);
  assert.equal(rs(`#![cfg(all(windows, target_env = "gnu"))]\n${T}`), null);

  const js = (source) => runs("a.test.ts", source, "один", () => null);
  const J = 'it("один", () => {});';
  for (const [want, source] of [
    ["all", J],
    ["all", `describe("a", () => {\n  it.each([["(", /["'(]/]])(\n    "один", () => {});\n});`],
    ["all", `describe.skip("a", () => {});\n${J}`],
    ["all", 'it.each<[string, (n: number) => string, string[]?]>([])("один", () => {});'],
    ["all", `const a = \`\${b ? \`(\` : "{"}\`; // it("\ndescribe.each(x)("%s", () => { ${J} });`],
    [null, `describe.skip("a", () => { ${J} });`],
    [null, `describe.skip("a", () => { describe("b", () => { ${J} }); });`],
    [null, `describe.skipIf(x)("a", () => { ${J} });`],
    [null, `describe.runIf(x)("a", () => { ${J} });`],
    [null, `describe.todo("a", () => { ${J} });`],
    [null, `describe("a", { skip: true }, () => { ${J} });`],
    [null, `it.only("другой", () => {});\n${J}`],
    [null, 'it.skip("один", () => {});'],
    [null, 'it.skipIf(x)("один", () => {});'],
    [null, 'it.skip.each([1])("один", () => {});'],
    [null, 'it.todo("один");'],
    [null, 'test("один", { skip: true }, () => {});'],
    [null, 'test("один", { todo: "потом" }, () => {});'],
    [null, 'test("один", (t) => { t.skip(); });'],
    [null, `foo(); // ${J}`],
    [null, `/*\n${J}\n*/`],
    [null, `const s = '${J}';`],
    [null, `const s = \`\n${J}\n\`;`],
    [null, 'it("другой", () => "один");'],
  ])
    assert.equal(js(source), want, source);
});
