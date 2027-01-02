// Пакет для внешнего аудитора (docs/AUDIT.md, T-0188) не расходится с репо: файлы и тесты существуют, команды IPC названы,
// статусы сверенных угроз в THREAT_MODEL одинаковы в таблице и в разделе.
// Лежит здесь, а не рядом с документом: `npm test` этого пакета уже входит в init.sh.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { posix } from "node:path";
import { runs } from "./named-tests.mjs";

const root = new URL("../../../", import.meta.url);
const docs = new URL("docs/", root);
const read = (f) => readFileSync(new URL(f, docs), "utf8");
const audit = read("AUDIT.md");
const model = read("THREAT_MODEL.md");
const schema = JSON.parse(read("../packages/shared-types/schema/guardian.schema.json"));

const links = (text) => [...text.matchAll(/\]\(([^)\s]+)\)/g)].map((m) => m[1]);
const local = (url) => !/^(https?:|#)/.test(url);
/** Адрес файла по ссылке из docs/; null — ссылка ведёт за пределы репозитория. */
const inRepo = (link) => {
  const url = new URL(link.split("#")[0], docs);
  return url.href.startsWith(root.href) ? url : null;
};

test("ссылки на файлы репо существуют", () => {
  const files = links(audit).filter(local);
  assert.ok(files.length > 50, `ссылок: ${files.length}`);
  for (const f of files) {
    const url = inRepo(f);
    assert.ok(url, `ссылка за пределы репозитория: ${f}`);
    assert.ok(existsSync(url), f);
  }
  assert.ok(links(read("README.md")).includes("AUDIT.md"), "ссылка из docs/README.md");
});

/** Файл по пути от корня репо или null, если его нет. */
const repoFile = (path) => (existsSync(new URL(path, root)) ? readFileSync(new URL(path, root), "utf8") : null);

/** Имена тестов в обратных кавычках есть в файле (путь — от docs/); тест Rust — ещё и работает. */
function checkNames(file, names, readFile = repoFile) {
  const path = posix.join("docs", file);
  const source = readFile(path);
  assert.ok(source !== null, `нет файла ${file}`);
  for (const [, name] of names.matchAll(/`([^`]+)`/g)) {
    const found = path.endsWith(".rs") ? runs(path, source, name, readFile) !== null : source.includes(name);
    assert.ok(found, `${file}: нет работающего теста «${name}»`);
  }
}

// Формат: [файл](путь): `тест`, `тест`.
test("названные тесты есть в файлах", () => {
  const named = [...audit.matchAll(/\]\(([^)\s]+)\):((?:,?\s+`[^`]+`)+)/g)];
  assert.ok(named.length > 15, `файлов с тестами: ${named.length}`);
  for (const [, file, names] of named) checkNames(file, names);
});

/** Команды IPC без своей строки в таблице раздела «Команды IPC»: упоминание в тексте не считается. */
function commandErrors(text, commands) {
  const section = text.split("\n### Команды IPC\n")[1]?.split(/\n##+ /)[0] ?? "";
  const rows = new Set([...section.matchAll(/^\| `(\w+)` \|/gm)].map((m) => m[1]));
  return commands
    .filter((c) => !rows.has(c))
    .map((c) => `команда \`${c}\`: добавьте строку в таблицу раздела «Команды IPC» в docs/AUDIT.md`);
}

const cloudRoutes = (source) => [...source.matchAll(/\bapp\.(?:get|post|put|delete|route)\(\s*"([^"]+)"/g)].map((m) => m[1]);
const routeErrors = (text, routes) =>
  routes.filter((r) => !text.includes(`${r}\``)).map((r) => `маршрут ${r}: добавьте его в раздел «Маршруты облака» в docs/AUDIT.md`);

test("названы все команды IPC и все маршруты облака", () => {
  const commands = (schema.$defs ?? schema.definitions).IpcCommand.enum;
  assert.ok(commands.length > 0);
  assert.deepEqual(commandErrors(audit.replaceAll("\r\n", "\n"), commands), []);
  const routes = cloudRoutes(read("../services/cloud/src/core/app.ts"));
  assert.ok(routes.length > 0);
  assert.deepEqual(routeErrors(audit, routes), []);
});

test("команда без строки в таблице «Команды IPC» не засчитывается", () => {
  const table = "\n### Команды IPC\n\n| `one` | — | x |\n";
  assert.deepEqual(commandErrors(table, ["one"]), []);
  for (const text of [`${table}Ещё есть \`two\`.\n`, `${table}\n### Другое\n\n| \`two\` | — | x |\n`]) {
    const got = commandErrors(text, ["one", "two"]);
    assert.equal(got.length, 1);
    assert.match(got[0], /`two`.*«Команды IPC» в docs\/AUDIT\.md/);
  }
});

test("маршруты put, delete и route учитываются наравне с get и post", () => {
  for (const method of ["get", "post", "put", "delete", "route"]) {
    const routes = cloudRoutes(`  app.${method}("/v1/x", handler);`);
    assert.deepEqual(routes, ["/v1/x"], method);
    assert.deepEqual(routeErrors("| `PUT /v1/x` |", routes), []);
    assert.equal(routeErrors("без маршрута", routes).length, 1);
  }
});

test("ссылка за пределы репозитория — ошибка", () => {
  for (const ok of ["AUDIT.md", "../SECURITY.md#x", "adr/../../init.sh"]) assert.ok(inRepo(ok), ok);
  for (const bad of ["../../x.md", "../docs/../../x.md", "/etc/hosts", "C:/x.md", "file:///x.md"]) assert.equal(inRepo(bad), null, bad);
});

test("тест Rust засчитывается, только если он работает", () => {
  const check = (source) => checkNames("../x/tests/a.rs", "`one`", () => source);
  check("#[test]\nfn one() {}\n");
  for (const source of ["fn one() {}", "// #[test]\n// fn one() {}", "#[test]\n#[ignore]\nfn one() {}", null])
    assert.throws(() => check(source), assert.AssertionError, String(source));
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
