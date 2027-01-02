// Сверка VERSIONINFO exe в установщике (T-0231): installer/version-info.ps1 на подставных сведениях, без сборки.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("../../../installer/version-info.ps1", import.meta.url));

// pwsh в CI есть всегда (образы GitHub); локально без него проверка пропускается.
const noPwsh = !process.env.CI && spawnSync("pwsh", ["-v"]).status !== 0 && "pwsh не найден";

const exe = (base, description, extra = {}) => ({
  Name: `${base}.exe`,
  Info: {
    FileVersion: "0.1.0",
    ProductVersion: "0.1.0",
    ProductName: "Guardian AI",
    FileDescription: description,
    InternalName: base,
    OriginalFilename: `${base}.exe`,
    ...extra,
  },
});
const agent = (extra) => exe("guardian-agent", "Guardian AI: служба", extra);
const fix = exe("guardian-fix", "Guardian AI: помощник исправлений");
// Tauri пишет CompanyName, а InternalName и OriginalFilename не пишет.
const desktop = (extra) =>
  exe("guardian-desktop", "Guardian AI", { CompanyName: "Guardian AI", InternalName: null, OriginalFilename: null, ...extra });

const copyright = "Copyright 2026–2027 The Guardian AI Authors";

/** Все случаи за один запуск pwsh; для каждого — пустая строка или текст ошибки. */
function run(cases, scriptPath = script) {
  const code = `
    $ErrorActionPreference = 'Stop'
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new()
    . $env:GUARDIAN_SCRIPT
    $out = foreach ($c in ($env:GUARDIAN_CASES | ConvertFrom-Json)) {
      try { Assert-VersionInfo -Exes $c.exes -Version '0.1.0' -WithDesktop $c.desktop; '' } catch { "$_" }
    }
    ConvertTo-Json @($out)`;
  const r = spawnSync("pwsh", ["-NoProfile", "-NonInteractive", "-Command", code], {
    encoding: "utf8",
    env: { ...process.env, GUARDIAN_SCRIPT: scriptPath, GUARDIAN_CASES: JSON.stringify(cases) },
  });
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout);
}

test("текущий набор сведений проходит", { skip: noPwsh }, () => {
  assert.deepEqual(
    run([
      { exes: [agent(), fix], desktop: false },
      { exes: [agent(), fix, desktop()], desktop: true },
      { exes: [agent({ CompanyName: "Guardian AI", LegalCopyright: copyright }), fix], desktop: false },
    ]),
    ["", "", ""],
  );
});

test("лишнее или неверное поле — ошибка", { skip: noPwsh }, () => {
  const bad = {
    FileVersion: "0.1.1",
    ProductVersion: "0.1.1",
    ProductName: "Guardian",
    FileDescription: "Guardian AI",
    CompanyName: "Ivan",
    LegalCopyright: "Copyright Ivan",
    Comments: "x",
    LegalTrademarks: "x",
    PrivateBuild: "x",
    SpecialBuild: "x",
    InternalName: "other",
    OriginalFilename: "other.exe",
  };
  const results = run(Object.entries(bad).map(([k, v]) => ({ exes: [agent({ [k]: v }), fix], desktop: false })));
  Object.keys(bad).forEach((field, i) => assert.match(results[i], new RegExp(`guardian-agent\\.exe.*${field}`), field));
  const [internal] = run([{ exes: [agent(), fix, desktop({ InternalName: "other" })], desktop: true }]);
  assert.match(internal, /guardian-desktop\.exe.*InternalName/);
});

test("неверное число exe — ошибка", { skip: noPwsh }, () => {
  const results = run([
    { exes: [], desktop: false },
    { exes: [agent()], desktop: false },
    { exes: [agent(), fix], desktop: true },
    { exes: [agent(), fix, desktop()], desktop: false },
    { exes: [agent(), agent()], desktop: false },
  ]);
  for (const r of results) assert.match(r, /нужны/);
});

test("строка Copyright из NOTICE не по шаблону — ошибка", { skip: noPwsh }, (t) => {
  // Копия скрипта рядом с подставным NOTICE: скрипт читает ../NOTICE относительно себя.
  const root = mkdtempSync(join(tmpdir(), "guardian-notice-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, "installer"));
  const copy = join(root, "installer", "version-info.ps1");
  copyFileSync(script, copy);
  const check = (notice) => {
    writeFileSync(join(root, "NOTICE"), notice);
    return run([{ exes: [agent(), fix], desktop: false }], copy)[0];
  };

  assert.equal(check(`Guardian AI\n${copyright}\n`), "");
  for (const notice of ["Guardian AI\nCopyright Ivan\n", `Guardian AI\n\n${copyright}\n`, "Guardian AI\n"]) {
    assert.match(check(notice), /NOTICE/, JSON.stringify(notice));
  }
});
