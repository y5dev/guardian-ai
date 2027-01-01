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
const byPrefix = { event: "SecurityEvent", batch: "EventBatch", report: "ScanReport", advice: "ModelAdvice", airequest: "ReportRequest", aireport: "AiReport", program: "InstalledProgram", hello: "IpcHello", request: "IpcRequest", response: "IpcResponse" };
const validatorFor = (file) => ajv.getSchema(`${schema.$id}#/$defs/${byPrefix[file.replace(/^sem-/, "").split("-")[0]]}`);
const load = (dir) => readdirSync(join(root, "examples", dir)).map((f) => [f, JSON.parse(readFileSync(join(root, "examples", dir, f), "utf8"))]);

// Межполевая проверка неполноты: JSON Schema её не выражает; в Rust — ScanReport::validate (gen.mjs).
const gapsConsistent = ({ incomplete_components: ic = [], incomplete_reasons: ir = [] }) =>
  ic.every((c) => ir.some((g) => g.component === c)) &&
  ir.every((g) => ic.includes(g.component));
const reportOf = (f, doc) => (/^(sem-)?report-/.test(f) ? doc : /^(sem-)?response-/.test(f) ? doc.report : undefined);
const accepts = (f, doc) => validatorFor(f)(doc) && (reportOf(f, doc) === undefined || gapsConsistent(reportOf(f, doc)));

for (const [f, doc] of load("valid")) test(`valid/${f} принимается`, () => assert.ok(accepts(f, doc)));
for (const [f, doc] of load("invalid")) test(`invalid/${f} отклоняется`, () => assert.equal(accepts(f, doc), false));

// В памяти: ответ с отчётом, у которого неполнота не согласована, отклоняется.
test("response с несогласованной неполнотой в report отклоняется", () => {
  const ok = JSON.parse(readFileSync(join(root, "examples/valid/response-report.json"), "utf8"));
  assert.ok(accepts("response-report.json", ok));
  const bad = structuredClone(ok);
  bad.report.incomplete_components = ["firewall"];
  bad.report.incomplete_reasons = [];
  assert.equal(accepts("response-x.json", bad), false);
});
