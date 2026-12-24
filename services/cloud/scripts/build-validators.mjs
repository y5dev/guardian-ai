// Сборка валидаторов общей схемы ЗАРАНЕЕ (ajv standalone): в Workers компиляция схемы во время выполнения
// невозможна (new Function запрещён, ADR 0002). Схема — единственная, из packages/shared-types, копии нет.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Ajv from "ajv/dist/2020.js";
import standaloneCode from "ajv/dist/standalone/index.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const schema = JSON.parse(readFileSync(join(root, "../../packages/shared-types/schema/guardian.schema.json"), "utf8"));
const ajv = new Ajv({ strict: true, allErrors: false, code: { source: true, esm: true } });
ajv.addSchema(schema);
const code = standaloneCode(ajv, {
  validateSecurityEvent: `${schema.$id}#/$defs/SecurityEvent`,
  validateEventBatch: `${schema.$id}#/$defs/EventBatch`,
  validateReportRequest: `${schema.$id}#/$defs/ReportRequest`,
  validateAiReport: `${schema.$id}#/$defs/AiReport`,
});
const out = join(root, "src/generated/validators.js");
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, `// ГЕНЕРИРУЕТСЯ scripts/build-validators.mjs из общей схемы. Не править, не коммитить.\n// @ts-nocheck\n${code}`);
