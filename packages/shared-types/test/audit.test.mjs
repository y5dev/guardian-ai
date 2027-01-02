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

/** Файл по пути от корня репо; null — его нет или путь (в том числе через `%2e%2e`) ведёт за пределы `base`. */
const repoFile = (path, base = root) => {
  const url = new URL(path, base);
  return url.href.startsWith(base.href) && existsSync(url) ? readFileSync(url, "utf8") : null;
};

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

/** Расхождения таблицы раздела `### title` с кодом в обе стороны: упоминание в тексте строкой не считается. */
function tableErrors(text, title, row, kind, names) {
  const section = text.split(`\n### ${title}\n`)[1]?.split(/\n##+ /)[0] ?? "";
  const rows = new Set([...section.matchAll(row)].map((m) => m[1]));
  const where = `таблицу раздела «${title}» в docs/AUDIT.md`;
  return [
    ...names.filter((n) => !rows.has(n)).map((n) => `${kind} \`${n}\`: добавьте строку в ${where}`),
    ...[...rows].filter((n) => !names.includes(n)).map((n) => `${kind} \`${n}\`: в коде нет, уберите строку из ${where.replace("таблицу", "таблицы")}`),
  ];
}

const commandErrors = (text, commands) => tableErrors(text, "Команды IPC", /^\| `(\w+)` \|/gm, "команда", commands);
const routeErrors = (text, routes) => tableErrors(text, "Маршруты облака", /^\| `(?:[A-Z]+ )?(\/[^`\s]*)` \|/gm, "маршрут", routes);

/**
 * Полные пути маршрутов Hono: с префиксами вложенных роутеров из `x.route(префикс, роутер)`.
 * ponytail: поиск по тексту одного файла — путь из переменной не виден; роутер из другого файла даёт ошибку на префиксе.
 */
function cloudRoutes(source) {
  const strings = (s) => [...s.matchAll(/(["'`])([^"'`]*)\1/g)].map((m) => m[2]);
  const verbs = /(?:\b(\w+))?\.(?:get|post|put|delete|patch|all|options)\(\s*(["'`])([^"'`]+)\2/g;
  const on = /(?:\b(\w+))?\.on\(\s*(?:\[[^\]]*\]|["'`]\w+["'`])\s*,\s*(\[[^\]]*\]|(["'`])[^"'`]*\3)/g;
  // Без `/` в начале — не путь: `c.get("tokenHash")`.
  const routes = [
    ...[...source.matchAll(verbs)].map((m) => ({ router: m[1], path: m[3] })),
    ...[...source.matchAll(on)].flatMap((m) => strings(m[2]).map((path) => ({ router: m[1], path }))),
  ].filter((r) => r.path.startsWith("/"));
  const mounts = [...source.matchAll(/(?:\b(\w+))?\.route\(\s*(["'`])([^"'`]+)\2\s*,\s*(\w+)/g)].map((m) => ({ router: m[1], path: m[3], child: m[4] }));
  const join = (prefix, path) => prefix.replace(/\/$/, "") + (path === "/" && prefix ? "" : path) || "/";
  const full = (router, path, seen = []) => {
    const up = mounts.filter((m) => m.child === router && !seen.includes(router));
    return up.length ? up.flatMap((m) => full(m.router, join(m.path, path), [...seen, router])) : [path];
  };
  const empty = mounts.filter((m) => !routes.some((r) => r.router === m.child) && !mounts.some((x) => x.router === m.child));
  return [...new Set([...routes, ...empty].flatMap((r) => full(r.router, r.path)))];
}

test("названы все команды IPC и все маршруты облака", () => {
  const commands = (schema.$defs ?? schema.definitions).IpcCommand.enum;
  assert.ok(commands.length > 0);
  assert.deepEqual(commandErrors(audit.replaceAll("\r\n", "\n"), commands), []);
  const routes = cloudRoutes(read("../services/cloud/src/core/app.ts"));
  assert.ok(routes.length > 0);
  assert.deepEqual(routeErrors(audit.replaceAll("\r\n", "\n"), routes), []);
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

test("строка таблицы без команды в схеме — ошибка", () => {
  const got = commandErrors("\n### Команды IPC\n\n| `one` | — | x |\n| `gone` | — | x |\n", ["one"]);
  assert.equal(got.length, 1);
  assert.match(got[0], /`gone`: в коде нет/);
});

const routeTable = (...rows) => `\n### Маршруты облака\n\n${rows.map((r) => `| \`${r}\` | x |\n`).join("")}`;

test("маршрут любого метода, в любых кавычках и через on находится", () => {
  for (const method of ["get", "post", "put", "delete", "patch", "all", "options"])
    for (const q of [`"`, "'", "`"]) assert.deepEqual(cloudRoutes(`  app.${method}(${q}/v1/x${q}, handler);`), ["/v1/x"], method + q);
  assert.deepEqual(cloudRoutes(`app.on("PURGE", "/a", h); app.on(['PUT', 'DELETE'], ['/b', '/c'], h);`), ["/a", "/b", "/c"]);
  assert.deepEqual(cloudRoutes(`c.get("tokenHash"); app.use(h);`), []);
  for (const source of [`app.patch("/v1/x", h)`, `app.get('/v1/x', h)`]) {
    assert.equal(routeErrors(routeTable(), cloudRoutes(source)).length, 1, source);
    assert.deepEqual(routeErrors(routeTable("PATCH /v1/x"), cloudRoutes(source)), [], source);
  }
});

test("вложенный роутер даёт полный путь", () => {
  assert.deepEqual(cloudRoutes(`v1.post("/report", h); app.route("/v1", v1);`), ["/v1/report"]);
  assert.deepEqual(cloudRoutes(`a.get("/", h); b.route("/a", a); app.route("/b/", b);`), ["/b/a"]);
  // Роутер, маршрутов которого здесь нет, — префикс сам требует строки.
  assert.deepEqual(cloudRoutes(`app.route("/ext", imported);`), ["/ext"]);
});

test("маршрут сверяется со строкой таблицы целиком, а не подстрокой", () => {
  const text = `${routeTable("POST /v1/report")}Ещё \`/report\`.\n`;
  assert.deepEqual(routeErrors(text, ["/v1/report"]), []);
  const got = routeErrors(text, ["/v1/report", "/report"]);
  assert.equal(got.length, 1);
  assert.match(got[0], /`\/report`: добавьте/);
  assert.equal(routeErrors(text, []).length, 1);
});

test("ссылка за пределы репозитория — ошибка", () => {
  for (const ok of ["AUDIT.md", "../SECURITY.md#x", "adr/../../init.sh"]) assert.ok(inRepo(ok), ok);
  const bad = ["../../x.md", "../docs/../../x.md", "/etc/hosts", "C:/x.md", "file:///x.md", "%2e%2e/%2e%2e/x.md", "..\\..\\x.md", "//host/share/x.md"];
  for (const link of bad) assert.equal(inRepo(link), null, link);
});

test("названный тест за пределами репозитория не читается", () => {
  // Файл существует, но лежит выше `base`: отказ — из-за границы, а не из-за отсутствия.
  assert.ok(repoFile("AUDIT.md", docs));
  for (const path of ["../AGENTS.md", "%2e%2e/AGENTS.md"]) assert.equal(repoFile(path, docs), null, path);
  for (const file of ["../../x/src/a.rs", "%2e%2e/%2e%2e/x/src/a.rs"])
    assert.throws(() => checkNames(`../${file}`, "`one`"), /нет файла/, file);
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
