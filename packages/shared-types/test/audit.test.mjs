// Пакет для внешнего аудитора (docs/AUDIT.md, T-0188) не расходится с репо: файлы и тесты существуют, команды IPC названы,
// статусы сверенных угроз в THREAT_MODEL одинаковы в таблице и в разделе.
// Лежит здесь, а не рядом с документом: `npm test` этого пакета уже входит в init.sh.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { posix } from "node:path";
import { closing, mask, runs } from "./named-tests.mjs";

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

/** Тесты, названные в обратных кавычках, есть в файле (путь — от docs/) и работают; для JS/TS годится и имя `describe`. */
function checkNames(file, names, readFile = repoFile) {
  const path = posix.join("docs", file);
  const source = readFile(path);
  assert.ok(source !== null, `нет файла ${file}`);
  for (const [, name] of names.matchAll(/`([^`]+)`/g)) {
    const found = runs(path, source, name, readFile, true) !== null;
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
 * Полные пути маршрутов Hono и ошибки гейта. Роутер — переменная из `new Hono` и всё, что подключено через `route`;
 * вызовы у других объектов (`c.get`, `byId.get`) — не маршруты.
 * ponytail: разбор одного файла по тексту. Роутер, пришедший параметром или импортом и не названный в `route`, и вызов
 * вида `(app).get` не видны; префикс подключённого роутера из другого файла требует своей строки в таблице.
 */
function cloudRoutes(source) {
  const { code, strings } = mask(source, false);
  const errors = [];
  const back = (j) => {
    while (j >= 0 && /[\s?!]/.test(code[j])) j--;
    return j;
  };
  const opening = (j, open, close) => {
    for (let depth = 0; j >= 0; j--) {
      if (code[j] === close && code[j - 1] !== "=") depth++;
      else if (code[j] === open && --depth === 0) break;
    }
    return j;
  };
  /** Имя переменной в начале цепочки вызовов перед точкой в `dot`; `new Hono()…` — его переменная или "". */
  const receiver = (dot) => {
    for (let j = back(dot - 1); ; ) {
      const called = code[j] === ")";
      if (called) {
        j = back(opening(j, "(", ")") - 1);
        if (code[j] === ">") j = back(opening(j, "<", ">") - 1);
      }
      const name = code.slice(0, j + 1).match(/[\w$]*$/)[0];
      const before = back(j - name.length);
      if (!name) return null;
      if (code[before] === ".") {
        if (!called) return null;
        j = back(before - 1);
      } else if (!called) return name;
      else {
        const head = code.slice(0, before + 1);
        if (name !== "Hono" || !/\bnew$/.test(head)) return null;
        return head.slice(0, -3).match(/(\w+)\s*(?::[^=;]*)?=\s*$/)?.[1] ?? "";
      }
    }
  };
  /** Аргументы (или элементы массива), открытых скобкой в `open`: начало и замаскированный текст каждого. */
  const split = (open) => {
    const to = closing(code, open);
    const out = [];
    for (let i = open + 1, from = i; i <= to; i++) {
      if ("([{".includes(code[i]) && i < to) i = closing(code, i);
      else if (i === to || code[i] === ",") {
        const text = code.slice(from, i).trim();
        if (text) out.push({ at: from + code.slice(from, i).search(/\S/), text });
        from = i + 1;
      }
    }
    return out;
  };
  /** Путь-литерал с `/` в начале; иначе ошибка гейта и null. */
  const literal = (arg, what) => {
    const value = arg && /^(["'`])\s*\1$/.test(arg.text) ? strings.get(arg.at) : undefined;
    if (value?.startsWith("/") && !value.includes("${")) return value;
    const got = arg ? source.slice(arg.at, arg.at + arg.text.length) : "";
    errors.push(`${what}(${got}): маршрут без литерального пути — опишите его в AUDIT.md и объявите строкой`);
    return null;
  };

  const calls = [...code.matchAll(/\.\s*(get|post|put|delete|patch|all|options|on|route|basePath)\s*(?:<[^()]*>)?\(/g)].map((m) => ({
    method: m[1],
    router: receiver(m.index),
    args: split(m.index + m[0].length - 1),
  }));
  const declared = [...code.matchAll(/(\w+)\s*(?::[^=;]*)?=\s*new\s+Hono\b/g)].map((m) => m[1]);
  const mounting = calls.filter((c) => c.method === "route" && c.router !== null && c.args.length === 2);
  const routers = new Set(["", ...declared, ...mounting.flatMap((c) => [c.router, c.args[1].text])]);

  const routes = [];
  const mounts = [];
  for (const { method, router, args } of calls.filter((c) => routers.has(c.router))) {
    if (method === "basePath") errors.push("basePath(): префикс проверка не учитывает — задайте его через route");
    else if (method === "route") {
      const path = literal(args[0], method);
      if (path) mounts.push({ router, path, child: args[1]?.text });
    } else {
      const arg = args[method === "on" ? 1 : 0];
      for (const a of method === "on" && arg?.text.startsWith("[") ? split(arg.at) : [arg]) {
        const path = literal(a, method);
        if (path) routes.push({ router, path });
      }
    }
  }
  const join = (prefix, path) => prefix.replace(/\/$/, "") + (path === "/" && prefix ? "" : path) || "/";
  const full = (router, path, seen = []) => {
    const up = mounts.filter((m) => m.child === router && !seen.includes(router));
    return up.length ? up.flatMap((m) => full(m.router, join(m.path, path), [...seen, router])) : [path];
  };
  const empty = mounts.filter((m) => !routes.some((r) => r.router === m.child) && !mounts.some((x) => x.router === m.child));
  return { routes: [...new Set([...routes, ...empty].flatMap((r) => full(r.router, r.path)))], errors };
}

const APP = "services/cloud/src/core/app.ts";

/**
 * Страховка для `cloudRoutes`, который читает только `app.ts`: ошибки о том, что маршрут мог быть объявлен мимо него.
 * `path` — от корня репо.
 */
function routeGuard(path, source) {
  const { code, strings } = mask(source, false);
  const imports = [...code.matchAll(/\b(?:import|export)\s+([\w$\s{},*]*?)\s*\bfrom\s*(?=["'])/g)].map((m) => ({
    names: m[1],
    from: strings.get(m.index + m[0].length),
  }));
  const mount = /\.\s*mount\s*(?:<[^()]*>)?\(/.test(code);
  // Под другим именем `new H` проверки не увидят — ни здесь, ни в app.ts.
  const renamed =
    imports.some((i) => /\bHono\s+as\s+(?!Hono\b)\w/.test(i.names) || (i.from === "hono" && i.names.includes("*"))) &&
    "Hono импортирован под другим именем — проверка маршрутов его не увидит";
  const newHono = /\bnew\s+Hono\b/.test(code);
  // Вне app.ts само имя `Hono` — уже обход (`const H = Hono`, `extends Hono`); `import type` кода не создаёт.
  // Не повторяет ошибки `renamed` и `new Hono`.
  const mentioned = !renamed && !newHono && /\bHono\b/.test(code.replace(/\bimport\s+type\s+[\w$\s{},*]*?\bfrom\b/g, ""));
  // ponytail: путь модуля — только литералом; `import(name)` и склейку строк ловит ревью.
  const modules = [...code.matchAll(/\b(from|import|require)\b\s*(\()?\s*(?=["'`])/g)].map((m) => ({
    dynamic: m[1] !== "from" && m[2] === "(",
    from: strings.get(m.index + m[0].length) ?? "",
  }));
  const found =
    path === APP
      ? [
          mount && "mount: маршруты под префиксом не видны – опишите их в AUDIT.md и подключите через route",
        ]
      : [
          newHono && "new Hono",
          mentioned && "Hono",
          modules.some((i) => /^hono\/(tiny|quick)$/.test(i.from)) && "импорт из hono/tiny или hono/quick",
          modules.some((i) => i.dynamic && /^hono(\/|$)/.test(i.from)) && "динамический импорт или require hono",
          (/\bcreateFactory\b/.test(code) || imports.some((i) => i.from === "hono/factory" && /\bcreateApp\b|\*/.test(i.names))) &&
            "createFactory или createApp из hono/factory",
          mount && ".mount(",
          /\.\s*route\s*(?:<[^()]*>)?\(/.test(code) && ".route(",
        ].map((what) => what && `${what}: маршруты облака объявляются только в ${APP}`);
  return [renamed, ...found].filter(Boolean).map((e) => `${path}: ${e}`);
}

test("маршруты облака объявлены только в app.ts", () => {
  const dir = "services/cloud/src";
  const files = readdirSync(new URL(`${dir}/`, root), { recursive: true })
    .map((f) => `${dir}/${f.replaceAll("\\", "/")}`)
    .filter((f) => f.endsWith(".ts"));
  assert.ok(files.includes(APP) && files.length > 1, files.join());
  assert.deepEqual(files.flatMap((f) => routeGuard(f, repoFile(f))), []);
});

test("маршрут мимо app.ts — ошибка гейта с именем файла", () => {
  const other = "services/cloud/src/platform/x.ts";
  for (const [source, what] of [
    ["const api = new Hono();", "new Hono"],
    [`import { createFactory } from "hono/factory";`, "createFactory"],
    [`import { createApp as make } from "hono/factory";`, "createApp"],
    [`import * as f from "hono/factory";`, "createApp"],
    [`app.mount("/x", handler);`, ".mount("],
    [`app.route("/x", sub);`, ".route("],
    [`import { Hono as H } from "hono";\nexport const api = new H();`, "под другим именем"],
    [`import * as h from "hono";\nconst api = new h.Hono();`, "под другим именем"],
    [`export { Hono as H } from "hono";`, "под другим именем"],
    [`import { Hono } from "hono";\nconst H = Hono;`, ": Hono: "],
    [`import { Hono } from "hono";\nclass X extends Hono {}`, ": Hono: "],
    [`import * as t from "hono/tiny";`, "hono/tiny или hono/quick"],
    [`import * as q from "hono/quick";`, "hono/tiny или hono/quick"],
    [`import "hono/tiny";`, "hono/tiny или hono/quick"],
    [`const h = await import("hono");`, "динамический импорт"],
    [`const h = await import('hono/tiny-x');`, "динамический импорт"],
    ["const h = await import(`hono/factory`);", "динамический импорт"],
    [`const h = require("hono");`, "require hono"],
    [`const t = require('hono/tiny-x');`, "require hono"],
    [`import h = require("hono");`, "require hono"],
  ]) {
    const got = routeGuard(other, source);
    assert.equal(got.length, 1, source);
    assert.ok(got[0].startsWith(`${other}: `) && got[0].includes(what), got[0]);
  }
  assert.match(routeGuard(other, `require('hono/tiny');`).join("\n"), /require hono/);
  assert.deepEqual(routeGuard(other, `import { createApp } from "../core/app";\nimport { createMiddleware } from "hono/factory";\ncreateApp(deps); // new Hono, app.route("/x")\nconst s = ".mount(";`), []);
  // Только тип, а также имя и импорты в комментарии или строке — не ошибка.
  assert.deepEqual(routeGuard(other, `import type { Hono } from "hono";`), []);
  assert.deepEqual(routeGuard(other, `// const H = Hono; import("hono")\n/* class X extends Hono */\nconst s = 'Hono import("hono") from "hono/tiny"';`), []);
  assert.deepEqual(routeGuard(other, `// require("hono")\n/* require('hono/tiny') */\nconst s = 'require("hono")';\nconst t = "require('hono/tiny')";`), []);

  for (const [source, what] of [
    [`import { Hono as H } from "hono";`, "под другим именем"],
    [`import * as h from "hono";`, "под другим именем"],
    [`app.mount("/x", handler);`, "mount: маршруты под префиксом не видны – опишите их в AUDIT.md и подключите через route"],
  ]) {
    const got = routeGuard(APP, source);
    assert.equal(got.length, 1, source);
    assert.ok(got[0].startsWith(`${APP}: `) && got[0].includes(what), got[0]);
  }
  assert.deepEqual(routeGuard(APP, `import { Hono, type Context } from "hono";\nconst app = new Hono(); app.route("/v1", v1);`), []);
});

test("роутер находится под любым именем", () => {
  assert.deepEqual(cloudRoutes(`const api = new Hono(); api.get("/x", h)`), { routes: ["/x"], errors: [] });
});

test("названы все команды IPC и все маршруты облака", () => {
  const commands = (schema.$defs ?? schema.definitions).IpcCommand.enum;
  assert.ok(commands.length > 0);
  assert.deepEqual(commandErrors(audit.replaceAll("\r\n", "\n"), commands), []);
  const { routes, errors } = cloudRoutes(read("../services/cloud/src/core/app.ts"));
  assert.deepEqual(errors, []);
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

const hono = (code) => cloudRoutes(`const app = new Hono<{ Variables: { x: string } }>();\n${code}`);
const paths = (code) => {
  const { routes, errors } = hono(code);
  assert.deepEqual(errors, [], code);
  return routes;
};

test("маршрут любого метода, в любых кавычках и через on находится", () => {
  for (const method of ["get", "post", "put", "delete", "patch", "all", "options"])
    for (const q of [`"`, "'", "`"]) assert.deepEqual(paths(`  app.${method}(${q}/v1/x${q}, handler);`), ["/v1/x"], method + q);
  assert.deepEqual(paths(`app.on("PURGE", "/a", h); app.on(['PUT', 'DELETE'], ['/b', '/c'], h);`), ["/a", "/b", "/c"]);
  assert.deepEqual(paths(`app.use(h).get("/a", h)\n  .post("/b", h);`), ["/a", "/b"]);
  assert.deepEqual(cloudRoutes(`export default new Hono().get("/a", h);`).routes, ["/a"]);
  for (const source of [`app.patch("/v1/x", h)`, `app.get('/v1/x', h)`]) {
    assert.equal(routeErrors(routeTable(), paths(source)).length, 1, source);
    assert.deepEqual(routeErrors(routeTable("PATCH /v1/x"), paths(source)), [], source);
  }
});

test("маршрут без литерального пути — ошибка гейта", () => {
  for (const source of [
    `app.get("v1/x", h);`,
    `app.get(PATH, h);`,
    `app.all("*", h);`,
    `app.get(\`/v1/\${x}\`, h);`,
    `app.get("/v1/" + x, h);`,
    `app.use(h).get(PATH, h);`,
    `app.on("PUT", PATH, h);`,
    `app.on("PUT", ["/a", PATH], h);`,
    `app.route(PREFIX, sub);`,
    `sub.get(PATH, h); app.route("/s", sub);`,
  ]) {
    const { errors } = hono(source);
    assert.equal(errors.length, 1, source);
    assert.match(errors[0], /без литерального пути — опишите его в AUDIT\.md и объявите строкой/, source);
  }
});

test("вызовы не у роутера маршрутами не считаются", () => {
  assert.deepEqual(paths(`c.get("tokenHash"); byId.get(id); app.use(h); deps.store.delete(key); c.req.get(x); // app.get(PATH, h)\nconst s = "app.get(PATH)";`), []);
});

test("basePath не пропускается молча", () => {
  for (const source of [
    `const api = new Hono().basePath("/api"); api.get("/x", h);`,
    `app.basePath("/api").get("/x", h);`,
    `const api = app.basePath("/api");`,
  ])
    assert.match(hono(source).errors.join(), /basePath/, source);
});

test("вложенный роутер даёт полный путь", () => {
  assert.deepEqual(paths(`v1.post("/report", h); app.route("/v1", v1);`), ["/v1/report"]);
  assert.deepEqual(paths(`a.get("/", h); b.route("/a", a); app.route("/b/", b);`), ["/b/a"]);
  // Роутер, маршрутов которого здесь нет, — префикс сам требует строки.
  assert.deepEqual(paths(`app.route("/ext", imported);`), ["/ext"]);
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

test("тест JS/TS засчитывается, только если он объявлен и работает", () => {
  const check = (source, name = "один") => checkNames("../x/a.test.ts", `\`${name}\``, () => source);
  const T = 'it("один", () => {});';
  check(T);
  for (const source of [
    `// ${T}`,
    `/* ${T} */`,
    `const s = '${T}';`,
    'it("другой", () => "один");',
    'it.skip("один", () => {});',
    'test.todo("один");',
    'xit("один", () => {});',
    'xtest("один", () => {});',
    'xit.each([1])("один", () => {});',
    `xdescribe("a", () => { ${T} });`,
    'it("один", { skip: true }, () => {});',
    "const s = `${it('один', () => {})}`;",
    `describe.skip("a", () => { ${T} });`,
    `describe.skip("a", () => { describe("b", () => { ${T} }); });`,
    `it.only("другой", () => {});\n${T}`,
  ])
    assert.throws(() => check(source), assert.AssertionError, source);

  check(`describe("группа", () => { ${T} });`, "группа");
  // Без `blocks` (так ищет security-tests.test.mjs) имя `describe` тестом не считается.
  assert.equal(runs("a.test.ts", `describe("группа", () => { ${T} });`, "группа"), null);
  for (const source of [
    'describe("группа", () => {});',
    'describe("группа", () => { it.skip("x", () => {}); });',
    `describe.skip("группа", () => { ${T} });`,
    `describe.skip("a", () => { describe("группа", () => { ${T} }); });`,
    `describe("группа", () => {});\n${T}`,
    `xdescribe("группа", () => { ${T} });`,
    'describe("группа", () => { xit("x", () => {}); });',
  ])
    assert.throws(() => check(source, "группа"), assert.AssertionError, source);

  const template = "it.each(x)(`${what} → 502`, () => {});";
  check(template, "${what} → 502");
  for (const name of ["${other} → 502", "${what} → 50", "502"]) assert.throws(() => check(template, name), assert.AssertionError, name);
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
