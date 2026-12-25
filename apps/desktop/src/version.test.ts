import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

// Номер версии один — `version` в agent/Cargo.toml (его получает MSI, installer/README.md «Сборка»). Десктоп обязан
// совпадать: build.ps1 -WithDesktop сверяет ProductVersion guardian-desktop.exe (берётся из tauri.conf.json) с версией MSI.
const read = (p: string) => readFileSync(new URL(p, import.meta.url), "utf8");
const cargoVersion = (toml: string) => toml.match(/^\[package\]\s*\r?\nname = "[^"]+"\s*\nversion = "([^"]+)"/m)?.[1];
const lockVersion = (lock: string, name: string) => lock.match(new RegExp(`^name = "${name}"\\r?\\nversion = "([^"]+)"`, "m"))?.[1];

describe("версия десктопа равна версии службы", () => {
  const agent = cargoVersion(read("../../../agent/Cargo.toml"));

  it("версия службы вида x.y.z", () => {
    expect(agent).toMatch(/^\d+\.\d+\.\d+$/);
  });

  it("package.json, package-lock.json, Cargo.toml, Cargo.lock и tauri.conf.json", () => {
    const lock = JSON.parse(read("../package-lock.json"));
    expect({
      "package.json": JSON.parse(read("../package.json")).version,
      "package-lock.json": lock.version,
      'package-lock.json packages[""]': lock.packages[""].version,
      "src-tauri/Cargo.toml": cargoVersion(read("../src-tauri/Cargo.toml")),
      "src-tauri/Cargo.lock": lockVersion(read("../src-tauri/Cargo.lock"), "guardian-desktop"),
      "src-tauri/tauri.conf.json": JSON.parse(read("../src-tauri/tauri.conf.json")).version,
    }).toEqual({
      "package.json": agent,
      "package-lock.json": agent,
      'package-lock.json packages[""]': agent,
      "src-tauri/Cargo.toml": agent,
      "src-tauri/Cargo.lock": agent,
      "src-tauri/tauri.conf.json": agent,
    });
  });
});
