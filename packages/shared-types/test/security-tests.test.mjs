// Таблица «угроза – тест» (docs/SECURITY_TESTS.md): у каждой угрозы модели есть строка, названные тесты существуют.
// Лежит здесь, а не рядом с документом: `npm test` этого пакета уже входит в init.sh.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runs } from "./named-tests.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const read = (f) => readFileSync(join(root, f), "utf8");
const MODEL = read("docs/THREAT_MODEL.md");
const TABLE = read("docs/SECURITY_TESTS.md");

/** Номера угроз: строки сводной таблицы и заголовки разделов модели. */
const threats = (model) => [...new Set([...model.matchAll(/^(?:\| |### )(УГ-\d+)(?!\d)/gm)].map((m) => m[1]))];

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
