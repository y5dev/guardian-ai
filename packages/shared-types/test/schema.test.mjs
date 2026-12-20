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

for (const [f, doc] of load("valid")) test(`valid/${f} проходит`, () => assert.ok(validatorFor(f)(doc), JSON.stringify(validatorFor(f).errors)));
for (const [f, doc] of load("invalid")) test(`invalid/${f} отклоняется`, () => assert.equal(validatorFor(f)(doc), false));
