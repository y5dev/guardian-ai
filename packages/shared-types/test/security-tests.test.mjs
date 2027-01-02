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

/** Есть ли в тексте файла объявленный (не закомментированный и не пропускаемый) тест с таким именем. */
function declares(file, source, name) {
  const code = source.replace(/^\s*\/\/.*$/gm, "");
  if (file.endsWith(".rs")) {
    const m = code.match(new RegExp(`#\\[test\\]((?:\\s*#\\[[^\\]]*\\])*)\\s*fn ${esc(name)}\\(`));
    return m !== null && !m[1].includes("#[ignore");
  }
  return new RegExp(`^\\s*(?:it|test)(?:\\.each\\(.*\\))?\\((["'\`])${esc(name)}\\1\\s*,`, "m").test(code);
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
      const auto = item.match(/^`([^`]+)`: (`[^`]+`(?:, `[^`]+`)*)$/);
      if (!auto) {
        out.push(`${id}: не по формату: ${item}`);
        continue;
      }
      const source = file(auto[1]);
      if (source === null) {
        out.push(`${id}: нет файла ${auto[1]}`);
        continue;
      }
      for (const [, name] of auto[2].matchAll(/`([^`]+)`/g))
        if (!declares(auto[1], source, name)) out.push(`${id}: в ${auto[1]} нет теста «${name}»`);
    }
  }
  return out;
}

test("у каждой угрозы модели есть строка, названные файлы и тесты существуют", () => {
  assert.ok(threats(MODEL).length >= 21);
  assert.deepEqual(problems(MODEL, TABLE), []);
});

test("проверка ловит пропавшую строку, тест, файл, сценарий и причину", () => {
  const model = "| УГ-01 | x |\n### УГ-01. X\n### УГ-02. Y\n";
  const files = {
    "a.rs": "#[test]\nfn one() {}\n#[test]\n#[ignore]\nfn skipped() {}\n// #[test]\n// fn commented() {}\nfn helper() {}\n",
    "b.ts": 'it("два", () => {});\nit.skip("пропуск", () => {});\nit.each(Object.entries(X))("%s — три", () => {});\n// it("старый", () => {});\n',
    "docs/LAB.md": "### S1. Сценарий\n",
  };
  const readFile = (f) => files[f] ?? assert.fail(f);
  const row = (id, checks, status = "покрыто", gap = "—") => `| ${id} | что | ${checks} | ${status} | ${gap} |\n`;
  const one = row("УГ-01", "`a.rs`: `one`<br>`b.ts`: `два`, `%s — три`<br>Вручную: [S1](LAB.md)");
  const two = row("УГ-02", "—", "нет", "#46");
  assert.deepEqual(problems(model, one + two, readFile), []);

  for (const [what, table] of [
    ["УГ-02: нет строки", one],
    ["УГ-01: вторая строка", one + one + two],
    ["УГ-03: нет в модели", one + two + row("УГ-03", "`a.rs`: `one`")],
    ["УГ-01: в a.rs нет теста", row("УГ-01", "`a.rs`: `other`") + two],
    ["УГ-01: в a.rs нет теста", row("УГ-01", "`a.rs`: `skipped`") + two],
    ["УГ-01: в a.rs нет теста", row("УГ-01", "`a.rs`: `commented`") + two],
    ["УГ-01: в a.rs нет теста", row("УГ-01", "`a.rs`: `helper`") + two],
    ["УГ-01: в b.ts нет теста", row("УГ-01", "`b.ts`: `пропуск`") + two],
    ["УГ-01: в b.ts нет теста", row("УГ-01", "`b.ts`: `старый`") + two],
    ["УГ-01: нет файла", row("УГ-01", "`c.rs`: `one`") + two],
    ["УГ-01: нет сценария", row("УГ-01", "Вручную: [S2](LAB.md)") + two],
    ["УГ-01: не по формату", row("УГ-01", "`a.rs`") + two],
    ["УГ-01: нет ни теста", row("УГ-01", "—") + two],
    ["УГ-02: нет причины", one + row("УГ-02", "—", "нет")],
    ["УГ-02: нет причины", one + row("УГ-02", "`a.rs`: `one`", "частично")],
    ["УГ-02: итог", one + row("УГ-02", "`a.rs`: `one`", "да")],
  ]) {
    const got = problems(model, table, readFile);
    assert.ok(got.length === 1 && got[0].startsWith(what), `${what}: ${JSON.stringify(got)}`);
  }
});
