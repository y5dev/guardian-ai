// Список сторонних компонентов установщика с текстами лицензий (T-0212). Источник — Cargo.lock (cargo metadata) и
// package-lock.json; вызывается из build.ps1, поэтому всегда соответствует сборке. Руками файл не правят.
//   node installer/third-party.mjs <выходной файл> [--desktop]
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = dirname(here);
const desktopDir = join(root, "apps", "desktop");

// Разрешающие лицензии и MPL-2.0 (копилефт на уровне файлов: нужны текст и ссылка на исходный код).
const ALLOWED = new Set([
  "MIT", "MIT-0", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD", "Zlib", "Unicode-3.0", "CC0-1.0",
  "Unlicense", "MPL-2.0",
]);

/** SPDX-выражение совместимо, если из «A OR B» разрешена хотя бы одна, из «A AND B» — все. «/» в старых крейтах — OR. */
export function allowed(expression) {
  const tokens = (expression ?? "").replaceAll("/", " OR ").match(/\(|\)|[^\s()]+/g) ?? [];
  let i = 0;
  // Ошибка разбора бросается, а не считается «не разрешено»: иначе внешняя альтернатива OR перекрыла бы её.
  const broken = new SyntaxError("SPDX");
  const atom = () => {
    const token = tokens[i++];
    if (token === "(") {
      const value = or();
      if (tokens[i++] !== ")") throw broken;
      return value;
    }
    if ([undefined, ")", "AND", "OR", "WITH"].includes(token)) throw broken;
    return ALLOWED.has(token);
  };
  const and = () => {
    let value = atom();
    while (tokens[i] === "AND") (i++, (value = atom() && value));
    return value;
  };
  const or = () => {
    let value = and();
    while (tokens[i] === "OR") (i++, (value = and() || value));
    return value;
  };
  try {
    return or() && i === tokens.length;
  } catch (error) {
    if (error !== broken) throw error;
    return false;
  }
}

/** Крейты, которые попадают в бинарник: обычные зависимости (без dev и build) для Windows x64. */
function crates(manifest, rootName) {
  const meta = JSON.parse(
    execFileSync(
      "cargo",
      // --frozen: без сети. Крейты должны быть в кеше (cargo fetch), иначе ошибка.
      ["metadata", "--format-version", "1", "--frozen", "--filter-platform", "x86_64-pc-windows-msvc", "--manifest-path", manifest],
      { cwd: root, encoding: "utf8", maxBuffer: 256 * 1024 * 1024 },
    ),
  );
  const packages = new Map(meta.packages.map((p) => [p.id, p]));
  const nodes = new Map(meta.resolve.nodes.map((n) => [n.id, n]));
  const queue = meta.packages.filter((p) => p.name === rootName && !p.source).map((p) => p.id);
  if (!queue.length) throw new Error(`${manifest}: нет пакета ${rootName}`);
  const seen = new Set(queue);
  while (queue.length) {
    for (const dep of nodes.get(queue.pop()).deps) {
      if (seen.has(dep.pkg) || !dep.dep_kinds.some((k) => k.kind === null)) continue;
      seen.add(dep.pkg);
      queue.push(dep.pkg);
    }
  }
  return [...seen]
    .map((id) => packages.get(id))
    .filter((p) => p.source) // свои пакеты репозитория — без source
    .map((p) => ({
      kind: "cargo",
      name: p.name,
      version: p.version,
      license: p.license,
      url: `https://crates.io/crates/${p.name}/${p.version}`,
      dir: dirname(p.manifest_path),
    }));
}

function npmPackages() {
  const lock = JSON.parse(readFileSync(join(desktopDir, "package-lock.json"), "utf8"));
  return Object.entries(lock.packages)
    .filter(([path, p]) => path && !p.dev)
    .map(([path, p]) => {
      const name = path.split("node_modules/").at(-1);
      return {
        kind: "npm",
        name,
        version: p.version,
        license: p.license,
        url: `https://www.npmjs.com/package/${name}/v/${p.version}`,
        dir: join(desktopDir, path),
      };
    });
}

/** Компоненты сборки по алфавиту. Несовместимая лицензия — ошибка: замену решают в PR, а не молча. */
export function components({ desktop = false } = {}) {
  const found = [
    ...crates(join(root, "Cargo.toml"), "guardian-agent"),
    ...(desktop ? [...crates(join(desktopDir, "src-tauri", "Cargo.toml"), "guardian-desktop"), ...npmPackages()] : []),
  ];
  const unique = new Map(found.map((c) => [`${c.kind} ${c.name} ${c.version}`, c]));
  const list = [...unique.keys()].sort().map((key) => unique.get(key));
  const bad = list.filter((c) => !allowed(c.license));
  if (bad.length) {
    throw new Error(`Несовместимая или неизвестная лицензия: ${bad.map((c) => `${c.name} ${c.version} (${c.license})`).join(", ")}`);
  }
  return list;
}

const normalize = (text) => text.replaceAll("\r", "").trim();

/** Файлы из самого пакета; если самого текста лицензии там нет (пусто или только NOTICE/COPYRIGHT) — добавляется
 *  installer/licenses/<имя>.txt (взят из репозитория автора). */
function licenseTexts({ name, dir }) {
  const files = readdirSync(dir, { withFileTypes: true })
    .filter((f) => f.isFile() && /^(licen[cs]e|copying|copyright|notice|unlicense)/i.test(f.name))
    .map((f) => join(dir, f.name))
    .sort();
  const fallback = join(here, "licenses", `${name}.txt`);
  if (!files.some((f) => /^(licen[cs]e|copying|unlicense)/i.test(basename(f)))) {
    if (!existsSync(fallback)) throw new Error(`Нет текста лицензии: ${name} — добавьте ${fallback}`);
    files.push(fallback);
  }
  return files.map((f) => normalize(readFileSync(f, "utf8")));
}

export function render(list) {
  const extra = (title, file) => ({ title, texts: [normalize(readFileSync(join(here, "licenses", file), "utf8"))] });
  const entries = [
    ...list.map((c) => ({ title: `${c.name} ${c.version} (${c.license}) — ${c.url}`, texts: licenseTexts(c) })),
    extra("Стандартная библиотека Rust (MIT OR Apache-2.0) — https://github.com/rust-lang/rust", "rust-std.txt"),
    ...(list.some((c) => c.name === "webview2-com-sys")
      ? [extra("Microsoft WebView2Loader (из WebView2 SDK) — https://www.nuget.org/packages/Microsoft.Web.WebView2", "webview2-loader.txt")]
      : []),
  ];
  // Одинаковые тексты печатаются один раз, с перечнем компонентов.
  const texts = new Map();
  for (const entry of entries) {
    for (const text of new Set(entry.texts)) texts.set(text, [...(texts.get(text) ?? []), entry.title.split(" (")[0]]);
  }
  const line = "=".repeat(80);
  return [
    "Сторонние компоненты Guardian AI",
    "",
    "Guardian AI распространяется под лицензией Apache-2.0 (файл LICENSE). Ниже — компоненты других авторов,",
    "включённые в программу, и тексты их лицензий. Исходный код каждого компонента доступен по ссылке рядом с ним.",
    "Также в exe статически скомпонована библиотека времени выполнения Microsoft C (CRT).",
    "",
    ...entries.map((e) => e.title),
    ...[...texts].flatMap(([text, names]) => ["", line, names.join(", "), line, "", text]),
    "",
  ].join("\n");
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const [out, flag] = process.argv.slice(2);
  if (!out || (flag && flag !== "--desktop")) throw new Error("node installer/third-party.mjs <файл> [--desktop]");
  const list = components({ desktop: flag === "--desktop" });
  writeFileSync(out, render(list));
  console.log(`${out}: компонентов ${list.length}`);
}
