// Пакет для внешнего аудитора (docs/AUDIT.md, T-0188) не расходится с репо: файлы и тесты существуют, команды IPC названы,
// статусы сверенных угроз в THREAT_MODEL одинаковы в таблице и в разделе.
// Лежит здесь, а не рядом с документом: `npm test` этого пакета уже входит в init.sh.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";

const docs = new URL("../../../docs/", import.meta.url);
const read = (f) => readFileSync(new URL(f, docs), "utf8");
const audit = read("AUDIT.md");
const model = read("THREAT_MODEL.md");
const schema = JSON.parse(read("../packages/shared-types/schema/guardian.schema.json"));

const links = (text) => [...text.matchAll(/\]\(([^)\s]+)\)/g)].map((m) => m[1]);
const local = (url) => !/^(https?:|#)/.test(url);

test("ссылки на файлы репо существуют", () => {
  const files = links(audit).filter(local);
  assert.ok(files.length > 50, `ссылок: ${files.length}`);
  for (const f of files) assert.ok(existsSync(new URL(f.split("#")[0], docs)), f);
  assert.ok(links(read("README.md")).includes("AUDIT.md"), "ссылка из docs/README.md");
});

/** Имена тестов в обратных кавычках есть в файле (путь — от docs/). */
function checkNames(file, names) {
  const source = read(file);
  for (const [, name] of names.matchAll(/`([^`]+)`/g)) {
    const found = file.endsWith(".rs") ? new RegExp(`\\bfn ${name}\\(`).test(source) : source.includes(name);
    assert.ok(found, `${file}: ${name}`);
  }
}

// Формат: [файл](путь): `тест`, `тест`.
test("названные тесты есть в файлах", () => {
  const named = [...audit.matchAll(/\]\(([^)\s]+)\):((?:,?\s+`[^`]+`)+)/g)];
  assert.ok(named.length > 15, `файлов с тестами: ${named.length}`);
  for (const [, file, names] of named) checkNames(file, names);
});

test("названы все команды IPC и все маршруты облака", () => {
  const commands = (schema.$defs ?? schema.definitions).IpcCommand.enum;
  assert.ok(commands.length > 0);
  for (const c of commands) assert.ok(audit.includes(`\`${c}\``), c);
  const routes = [...read("../services/cloud/src/core/app.ts").matchAll(/app\.(?:get|post)\("([^"]+)"/g)].map((m) => m[1]);
  assert.ok(routes.length > 0);
  for (const r of routes) assert.ok(audit.includes(`${r}\``), r);
});

test("нет имён пользователей в путях, идентификаторов и секретов", () => {
  for (const re of [/[\\/](Users|home)[\\/]/i, /[\w.+-]+@[\w-]+\.\w+/, /\b[0-9a-f]{32,}\b/i, /\b[0-9a-f]{8}-[0-9a-f]{4}-/i, /GHSA-/i, /BEGIN [A-Z ]*KEY/])
    assert.doesNotMatch(audit, re);
});

/** Статус раздела — тот же, что в таблице, целиком: после него точка или конец, а не уточнение в скобках. */
const sameStatus = (cell, status) => status.startsWith(cell) && /^(\.|$)/.test(status.slice(cell.length));

test("уточнение статуса только в разделе — расхождение", () => {
  assert.ok(sameStatus("реализовано", "реализовано. Каркас — PR #79"));
  assert.ok(sameStatus("реализовано", "реализовано"));
  assert.ok(!sameStatus("реализовано", "реализовано (частично: модель не подключена). PR #94"));
});

// Только угрозы, сверенные с кодом в T-0188: у остальных раздел описывает статус своими словами.
test("статусы угроз в таблице и в разделе совпадают, «реализовано» — с PR и тестом", () => {
  for (const id of ["УГ-10", "УГ-11", "УГ-12", "УГ-13", "УГ-18", "УГ-21"]) {
    const cell = model.match(new RegExp(`^\\| ${id} \\|.*\\| ([^|]+) \\|$`, "m"))?.[1];
    const section = model.split(`\n### ${id}. `)[1]?.split(/\n##+ /)[0];
    const status = section?.split("**Статус:** ")[1]?.replace(/\s+/g, " ");
    assert.ok(cell && status, id);
    assert.ok(sameStatus(cell, status), `${id}: в таблице «${cell}», в разделе «${status.slice(0, 80)}»`);
    if (cell.startsWith("реализовано")) {
      assert.match(status, /PR #\d+/, id);
      const tests = [...status.matchAll(/`([\w./-]+\.\w+)`:((?:,?\s+`[^`]+`)+)/g)];
      assert.ok(tests.length > 0, `${id}: не назван тест`);
      for (const [, file, names] of tests) checkNames(`../${file}`, names);
    }
  }
});
