// Лицензия проекта (T-0212): LICENSE/NOTICE, поле в каждом манифесте, список сторонних компонентов по lock-файлам.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { allowed, components } from "../../../installer/third-party.mjs";

const root = new URL("../../../", import.meta.url);
const read = (p) => readFileSync(new URL(p, root), "utf8");
const manifests = (name) =>
  execFileSync("git", ["ls-files", `:(glob)**/${name}`], { cwd: root, encoding: "utf8" }).split("\n").filter(Boolean);

test("LICENSE — официальный текст Apache-2.0, NOTICE — без имён и адресов", () => {
  assert.equal(
    createHash("sha256").update(read("LICENSE").replaceAll("\r", "")).digest("hex"),
    "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
  );
  assert.equal(read("NOTICE"), "Guardian AI\nCopyright 2026–2027 The Guardian AI Authors\n");
});

test("поле лицензии есть в каждом манифесте Rust и npm", () => {
  const cargo = manifests("Cargo.toml").filter((f) => /^\[package\]/m.test(read(f)));
  const npm = manifests("package.json");
  assert.ok(cargo.length >= 7 && npm.length >= 3);
  for (const f of cargo) assert.match(read(f), /^license = "Apache-2\.0"\r?$/m, f);
  for (const f of npm) {
    assert.equal(JSON.parse(read(f)).license, "Apache-2.0", f);
    assert.equal(JSON.parse(read(f.replace("package.json", "package-lock.json"))).packages[""].license, "Apache-2.0", f);
  }
});

test("проверка совместимости: OR — любая из разрешённых, AND — все, неизвестная — отказ", () => {
  for (const ok of ["MIT", "MIT/Apache-2.0", "(MIT OR Apache-2.0) AND Unicode-3.0", "GPL-3.0-only OR MIT"])
    assert.equal(allowed(ok), true, ok);
  for (const bad of ["GPL-3.0-only", "MIT AND GPL-2.0-only", "(MIT GPL-3.0-only", "SSPL-1.0", "", undefined]) assert.equal(allowed(bad), false, String(bad));
  // Ошибка разбора внутри скобок отклоняет всё выражение, разрешённая альтернатива OR её не перекрывает.
  for (const broken of ["(MIT GPL-3.0-only OR MIT", "(MIT GPL-3.0-only) OR MIT", "(AND) OR MIT", "() OR MIT", "(MIT OR) OR MIT", "(MIT AND) OR MIT"])
    assert.equal(allowed(broken), false, broken);
});

// cargo в CI есть всегда (init.sh это проверяет); локально без cargo Rust-часть пропускается.
const noCargo = !process.env.CI && spawnSync("cargo", ["--version"]).status !== 0;

test("список сторонних компонентов соответствует lock-файлам, лицензии совместимы", { skip: noCargo }, (t) => {
  // components() в сеть не ходит (--frozen), поэтому крейты скачиваются здесь. В CI — без --target: на Linux нужны и
  // крейты хоста. Вне CI в сеть не ходим: нет крейтов в кеше cargo — пропуск.
  const offline = process.env.CI
    ? []
    : ["--offline", "--target", "x86_64-pc-windows-msvc", "--target", execFileSync("rustc", ["--print", "host-tuple"], { encoding: "utf8" }).trim()];
  for (const manifest of ["Cargo.toml", "apps/desktop/src-tauri/Cargo.toml"]) {
    const fetch = spawnSync("cargo", ["fetch", "--locked", ...offline, "--manifest-path", manifest], { cwd: root, encoding: "utf8" });
    if (fetch.status !== 0 && !process.env.CI)
      return t.skip(`крейты ${manifest} не в кеше cargo — выполните cargo fetch при сети (в CI проверка обязательна): ${fetch.stderr.trim()}`);
    assert.equal(fetch.status, 0, fetch.stderr);
  }
  const list = components({ desktop: true }); // бросает на несовместимой лицензии
  const locked = read("Cargo.lock") + read("apps/desktop/src-tauri/Cargo.lock");
  const npmLock = JSON.parse(read("apps/desktop/package-lock.json")).packages;
  for (const c of list.filter((c) => c.kind === "cargo"))
    assert.match(locked, new RegExp(`name = "${c.name}"\\r?\\nversion = "${c.version.replaceAll("+", "\\+")}"`), c.name);
  const prod = Object.entries(npmLock).filter(([path, p]) => path && !p.dev);
  assert.deepEqual(
    list.filter((c) => c.kind === "npm").map((c) => `${c.name}@${c.version}`).sort(),
    prod.map(([path, p]) => `${path.split("node_modules/").at(-1)}@${p.version}`).sort(),
  );
  for (const name of ["serde", "tauri", "react", "react-dom"]) assert.ok(list.some((c) => c.name === name), name);
  // Только тестовые и сборочные зависимости в пакет не входят.
  for (const name of ["rcgen", "tauri-build", "vite"]) assert.ok(!list.some((c) => c.name === name), name);
});
