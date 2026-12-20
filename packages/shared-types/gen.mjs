// Генератор типов из schema/guardian.schema.json. Без зависимостей.
//   node gen.mjs          — записать src/generated.ts и rust/src/generated.rs
//   node gen.mjs --check  — код 1, если сгенерированное не совпадает с файлами (гейт в init.sh/CI)
// ponytail: поддержан только используемый в схеме поднабор JSON Schema; неизвестное ключевое слово — ошибка, не молчание.
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(fileURLToPath(import.meta.url));
const defs = JSON.parse(readFileSync(join(root, "schema/guardian.schema.json"), "utf8")).$defs;
const HEADER = "// ГЕНЕРИРУЕТСЯ из packages/shared-types/schema/guardian.schema.json (node gen.mjs). Не править руками.\n";

const pascal = (s) => s.split(/[^A-Za-z0-9]+/).filter(Boolean).map((w) => w[0].toUpperCase() + w.slice(1)).join("");
const variant = (v) => { const p = pascal(v); return /^[0-9]/.test(p) ? `V${p}` : p; };
const refName = (p) => p.$ref.replace("#/$defs/", "");
// Скаляры-алиасы (Uuid, Timestamp) — просто string.
const isAlias = (d) => d.type === "string" && !d.enum;

function tsType(p) {
  if (p.$ref) return isAlias(defs[refName(p)]) ? "string" : refName(p);
  if (p.type === "string") return "string";
  if (p.type === "integer") return "number";
  if (p.type === "boolean") return "boolean";
  if (p.type === "array") return `${tsType(p.items)}[]`;
  throw new Error(`неподдерживаемый тип: ${JSON.stringify(p)}`);
}
function rsType(p) {
  if (p.$ref) return isAlias(defs[refName(p)]) ? "String" : refName(p);
  if (p.type === "string") return "String";
  if (p.type === "integer") return p.minimum >= 0 ? "u32" : "i64";
  if (p.type === "boolean") return "bool";
  if (p.type === "array") return `Vec<${rsType(p.items)}>`;
  throw new Error(`неподдерживаемый тип: ${JSON.stringify(p)}`);
}

let ts = HEADER, rs = HEADER + "\nuse serde::{Deserialize, Serialize};\n";
for (const [name, d] of Object.entries(defs)) {
  if (isAlias(d)) continue;
  const doc = d.description ? d.description.replace(/\n/g, " ") : "";
  if (d.enum) {
    ts += `\n${doc ? `/** ${doc} */\n` : ""}export type ${name} = ${d.enum.map((v) => JSON.stringify(v)).join(" | ")};\n`;
    rs += `\n${doc ? `/// ${doc}\n` : ""}#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]\npub enum ${name} {\n`;
    for (const v of d.enum) rs += `    #[serde(rename = ${JSON.stringify(v)})]\n    ${variant(v)},\n`;
    rs += "}\n";
  } else if (d.type === "object" && d.additionalProperties === false) {
    ts += `\n${doc ? `/** ${doc} */\n` : ""}export interface ${name} {\n`;
    rs += `\n${doc ? `/// ${doc}\n` : ""}#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]\n#[serde(deny_unknown_fields)]\npub struct ${name} {\n`;
    for (const [k, p] of Object.entries(d.properties)) {
      const req = d.required?.includes(k);
      ts += `  ${k}${req ? "" : "?"}: ${tsType(p)};\n`;
      if (!req) rs += `    #[serde(default, skip_serializing_if = "Option::is_none")]\n`;
      rs += `    pub ${k}: ${req ? rsType(p) : `Option<${rsType(p)}>`},\n`;
    }
    ts += "}\n"; rs += "}\n";
  } else throw new Error(`неподдерживаемое определение ${name}`);
}

const out = [[join(root, "src/generated.ts"), ts], [join(root, "rust/src/generated.rs"), rs]];
if (process.argv.includes("--check")) {
  const stale = out.filter(([f, c]) => !existsSync(f) || readFileSync(f, "utf8") !== c);
  if (stale.length) { console.error("Сгенерированные типы устарели, запустите `node packages/shared-types/gen.mjs`:", stale.map(([f]) => f).join(", ")); process.exit(1); }
  console.log("shared-types: сгенерированные типы актуальны");
} else for (const [f, c] of out) writeFileSync(f, c);
