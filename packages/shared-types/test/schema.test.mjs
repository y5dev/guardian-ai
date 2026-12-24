import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Ajv from "ajv/dist/2020.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const schema = JSON.parse(readFileSync(join(root, "schema/guardian.schema.json"), "utf8"));
const ajv = new Ajv({ strict: true, allErrors: true });
ajv.addSchema(schema);
const byPrefix = { event: "SecurityEvent", report: "ScanReport", advice: "ModelAdvice", program: "InstalledProgram", hello: "IpcHello", request: "IpcRequest", response: "IpcResponse" };
const validatorFor = (file) => ajv.getSchema(`${schema.$id}#/$defs/${byPrefix[file.replace(/^sem-/, "").split("-")[0]]}`);
const load = (dir) => readdirSync(join(root, "examples", dir)).map((f) => [f, JSON.parse(readFileSync(join(root, "examples", dir, f), "utf8"))]);

// Межполевая проверка неполноты: JSON Schema её не выражает; в Rust — ScanReport::validate (gen.mjs).
const gapsConsistent = ({ incomplete_components: ic = [], incomplete_reasons: ir = [] }) =>
  ic.every((c) => ir.some((g) => g.component === c)) &&
  ir.every((g) => ic.includes(g.component));
const accepts = (f, doc) => validatorFor(f)(doc) && (!/^(sem-)?report-/.test(f) || gapsConsistent(doc));

for (const [f, doc] of load("valid")) test(`valid/${f} принимается`, () => assert.ok(accepts(f, doc)));
for (const [f, doc] of load("invalid")) test(`invalid/${f} отклоняется`, () => assert.equal(accepts(f, doc), false));
