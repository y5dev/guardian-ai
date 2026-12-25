// Генератор типов из schema/guardian.schema.json. Без зависимостей.
//   node gen.mjs          — записать src/generated.ts и rust/src/generated.rs
//   node gen.mjs --check  — код 1, если сгенерированное не совпадает с файлами (гейт в init.sh/CI)
// ponytail: поддержан только используемый в схеме поднабор JSON Schema; неизвестное ключевое слово — ошибка, не молчание.
// Шаблоны (pattern) в Rust проверяются ручными функциями из RUST_CHECKS (без regex), привязка — по имени $defs.
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(fileURLToPath(import.meta.url));
const defs = JSON.parse(readFileSync(join(root, "schema/guardian.schema.json"), "utf8")).$defs;
const HEADER = "// ГЕНЕРИРУЕТСЯ из packages/shared-types/schema/guardian.schema.json (node gen.mjs). Не править руками.\n";

const pascal = (s) => s.split(/[^A-Za-z0-9]+/).filter(Boolean).map((w) => w[0].toUpperCase() + w.slice(1)).join("");
const snake = (s) => s.replace(/[A-Z]/g, (c, i) => (i ? "_" : "") + c.toLowerCase());
const variant = (v) => { const p = pascal(v); return /^[0-9]/.test(p) ? `V${p}` : p; };
const refName = (p) => p.$ref.replace("#/$defs/", "");
const doc = (d) => (d.description ? d.description.replace(/\s*\n\s*/g, " ").replace(/\*\//g, "*\\/") : "");
const isAlias = (d) => d.type === "string" && !d.enum;
const isObject = (d) => d.type === "object";
for (const [n, d] of Object.entries(defs)) if (!/^[A-Z][A-Za-z0-9]*$/.test(n)) throw new Error(`имя определения: ${n}`);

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
// Вид значения для геттера: str | copy | obj | vec
function kind(p) {
  if (p.type === "array") return "vec";
  if (p.$ref) { const d = defs[refName(p)]; return isAlias(d) ? "str" : isObject(d) ? "obj" : "copy"; }
  return p.type === "string" ? "str" : "copy";
}

// Cf/Co/Zl/Zp перечислены явно (без крейта unicode): при обновлении Unicode сверить список с \\p{Cf}.
// Ручные проверки шаблонов (parity со схемой; регистр — как в схеме). Ключ — имя $defs с pattern.
const RUST_CHECKS = {
  Uuid: `fn check_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| {
            if matches!(i, 8 | 13 | 18 | 23) { c == b'-' } else { c.is_ascii_digit() || (b'a'..=b'f').contains(&c) }
        })
}`,
  Timestamp: `fn check_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 {
        return false;
    }
    let digits = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18].iter().all(|&i| b[i].is_ascii_digit());
    let seps = b[4] == b'-' && b[7] == b'-' && b[10] == b'T' && b[13] == b':' && b[16] == b':';
    digits
        && seps
        && match &b[19..] {
            [b'Z'] => true,
            [b'.', mid @ .., b'Z'] => !mid.is_empty() && mid.iter().all(u8::is_ascii_digit),
            _ => false,
        }
}`,
  RuleId: `fn check_rule_id(s: &str) -> bool {
    match s.split_once('-') {
        Some((a, n)) => (2..=4).contains(&a.len()) && a.bytes().all(|c| c.is_ascii_uppercase()) && n.len() == 3 && n.bytes().all(|c| c.is_ascii_digit()),
        None => false,
    }
}`,
  IpcToken: `fn check_ipc_token(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}`,
  SafeText: `fn check_safe_text(s: &str) -> bool {
    s.chars().all(|c| {
        !c.is_control() && !matches!(c, '\\u{AD}' | '\\u{600}'..='\\u{605}' | '\\u{61C}' | '\\u{6DD}' | '\\u{70F}' | '\\u{890}'..='\\u{891}' | '\\u{8E2}' | '\\u{180E}' | '\\u{200B}'..='\\u{200F}' | '\\u{202A}'..='\\u{202E}' | '\\u{2060}'..='\\u{2064}' | '\\u{2066}'..='\\u{206F}' | '\\u{FEFF}' | '\\u{FFF9}'..='\\u{FFFB}' | '\\u{110BD}' | '\\u{110CD}' | '\\u{13430}'..='\\u{1343F}' | '\\u{1BCA0}'..='\\u{1BCA3}' | '\\u{1D173}'..='\\u{1D17A}' | '\\u{E0001}' | '\\u{E0020}'..='\\u{E007F}' | '\\u{2028}' | '\\u{2029}' | '\\u{E000}'..='\\u{F8FF}' | '\\u{F0000}'..='\\u{FFFFD}' | '\\u{100000}'..='\\u{10FFFD}')
    })
}`,
  Path: `fn check_path(s: &str) -> bool {
    let is_sep = |c: char| c == '\\\\' || c == '/';
    if !check_safe_text(s) {
        return false;
    }
    let l = s.to_ascii_lowercase();
    if l.starts_with("file:") {
        return false;
    }
    let mut it = l.chars();
    if matches!((it.next(), it.next(), it.next(), it.next()), (Some(a), Some('?'), Some('?'), Some(b)) if is_sep(a) && is_sep(b)) {
        return false;
    }
    let cs: Vec<char> = l.chars().collect();
    if cs.windows(2).any(|w| is_sep(w[0]) && is_sep(w[1])) {
        return false;
    }
    let rest = if cs.len() >= 2 && cs[0].is_ascii_alphabetic() && cs[1] == ':' { &l[2..] } else { l.as_str() };
    match rest.strip_prefix(is_sep) {
        Some(r) => ["users", "documents and settings"]
            .iter()
            .all(|seg| !r.strip_prefix(seg).is_some_and(|t| t.starts_with(is_sep))),
        None => true,
    }
}`,
};
const checkFn = { Uuid: "check_uuid", Timestamp: "check_timestamp", IpcToken: "check_ipc_token", RuleId: "check_rule_id", SafeText: "check_safe_text", Path: "check_path" };
for (const [n, d] of Object.entries(defs)) if (d.pattern && !RUST_CHECKS[n]) throw new Error(`для шаблона ${n} нет ручной проверки в RUST_CHECKS`);

const CONSTRAINT_KEYS = new Set(["type", "$ref", "description", "pattern", "minLength", "maxLength", "minimum", "maximum", "minItems", "maxItems", "items", "enum"]);
function propChecks(k, p, def) {
  const c = { ...(p.$ref ? defs[refName(p)] : {}), ...p };
  for (const key of Object.keys(p)) if (!CONSTRAINT_KEYS.has(key)) throw new Error(`${def}.${k}: неподдерживаемое ключевое слово ${key}`);
  if (p.pattern) throw new Error(`${def}.${k}: pattern только в $defs`);
  let out = "";
  const e = (msg) => `return Err(err("${k}", "${msg}"));`;
  if (c.minLength != null) out += `if v.chars().count() < ${c.minLength} { ${e(`короче ${c.minLength} символов`)} }\n`;
  if (c.maxLength != null) out += `if v.chars().count() > ${c.maxLength} { ${e(`длиннее ${c.maxLength} символов`)} }\n`;
  if (p.$ref && defs[refName(p)].pattern) out += `if !${checkFn[refName(p)]}(v) { ${e("не соответствует шаблону")} }\n`;
  if (p.type === "integer") {
    if (c.minimum > 0) out += `if *v < ${c.minimum} { ${e(`меньше ${c.minimum}`)} }\n`;
    if (c.maximum != null) out += `if *v > ${c.maximum} { ${e(`больше ${c.maximum}`)} }\n`;
  }
  if (c.minItems != null) out += `if ${c.minItems === 1 ? "v.is_empty()" : `v.len() < ${c.minItems}`} { ${e(`меньше ${c.minItems} элементов`)} }\n`;
  if (c.maxItems != null) out += `if v.len() > ${c.maxItems} { ${e(`больше ${c.maxItems} элементов`)} }\n`;
  return out;
}

let ts = HEADER;
let rs = `${HEADER}#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use std::fmt;

/// Верхняя граница размера документа при разборе (защита от раздувания до разбора serde).
// ponytail: одна общая граница; уточнить по типам, если реальные документы окажутся заметно меньше.
pub const MAX_DOCUMENT_BYTES: usize = 8 * 1024 * 1024;

/// Ошибка разбора или проверки. parse_*: только категория serde_json, строка и столбец (serde цитирует входное значение — оно не попадает в ошибку); validate(): имя поля и фиксированная причина.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

fn err(field: &str, reason: &str) -> Error {
    Error(format!("{field}: {reason}"))
}

${Object.keys(RUST_CHECKS).map((n) => RUST_CHECKS[n]).join("\n\n")}
`;

for (const [name, d] of Object.entries(defs)) {
  if (isAlias(d)) continue;
  if (d.enum) {
    ts += `\n${doc(d) ? `/** ${doc(d)} */\n` : ""}export type ${name} = ${d.enum.map((v) => JSON.stringify(v)).join(" | ")};\n`;
    rs += `\n${doc(d) ? `/// ${doc(d)}\n` : ""}#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]\npub enum ${name} {\n`;
    for (const v of d.enum) rs += `    #[serde(rename = ${JSON.stringify(v)})]\n    ${variant(v)},\n`;
    rs += "}\n";
  } else if (isObject(d) && d.additionalProperties === false) {
    const props = Object.entries(d.properties);
    for (const [k] of props) if (!/^[a-z_][a-z0-9_]*$/.test(k)) throw new Error(`${name}: недопустимое имя свойства ${k}`);
    const req = (k) => d.required?.includes(k);
    const rt = (k, p) => (req(k) ? rsType(p) : `Option<${rsType(p)}>`);
    ts += `\n${doc(d) ? `/** ${doc(d)} */\n` : ""}export interface ${name} {\n`;
    for (const [k, p] of props) ts += `  ${k}${req(k) ? "" : "?"}: ${tsType(p)};\n`;
    ts += "}\n";

    // Публичный тип: поля приватны, собрать можно только через new()/parse_*/serde — всё проходит validate().
    rs += `\n${doc(d) ? `/// ${doc(d)}\n` : ""}#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]\n#[serde(try_from = "${name}Raw")]\npub struct ${name} {\n`;
    for (const [k, p] of props) rs += `${req(k) ? "" : `    #[serde(skip_serializing_if = "Option::is_none")]\n`}    ${k}: ${rt(k, p)},\n`;
    rs += `}\n\n#[derive(Deserialize)]\n#[serde(deny_unknown_fields)]\nstruct ${name}Raw {\n`;
    for (const [k, p] of props) rs += `${req(k) ? "" : "    #[serde(default)]\n"}    ${k}: ${rt(k, p)},\n`;
    rs += `}\n\nimpl TryFrom<${name}Raw> for ${name} {\n    type Error = Error;\n\n    fn try_from(r: ${name}Raw) -> Result<Self, Error> {\n        let v = Self {\n`;
    for (const [k] of props) rs += `            ${k}: r.${k},\n`;
    rs += `        };\n        v.validate()?;\n        Ok(v)\n    }\n}\n\nimpl ${name} {\n`;
    rs += `    #[allow(clippy::too_many_arguments)]\n    pub fn new(${props.map(([k, p]) => `${k}: ${rt(k, p)}`).join(", ")}) -> Result<Self, Error> {\n`;
    rs += `        let v = Self { ${props.map(([k]) => k).join(", ")} };\n        v.validate()?;\n        Ok(v)\n    }\n\n`;
    rs += `    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.\n    pub fn validate(&self) -> Result<(), Error> {\n`;
    for (const [k, p] of props) {
      const body = propChecks(k, p, name);
      if (!body) continue;
      rs += req(k) ? `        {\n            let v = &self.${k};\n${body}        }\n` : `        if let Some(v) = &self.${k} {\n${body}        }\n`;
    }
    // Межполевые проверки, которые схема (JSON Schema) выразить не может; в TS их повторяет test/schema.test.mjs.
    if (name === "ScanReport") rs += `        for c in &self.incomplete_components {
            if !self.incomplete_reasons.iter().any(|g| g.component() == *c) { return Err(err("incomplete_reasons", "у неполного компонента нет причины")); }
        }
        for g in &self.incomplete_reasons {
            if !self.incomplete_components.contains(&g.component()) { return Err(err("incomplete_reasons", "причина относится к компоненту, которого нет в incomplete_components")); }
        }
`;
    rs += `        Ok(())\n    }\n`;
    for (const [k, p] of props) {
      const kd = kind(p), r = rsType(p);
      let ret, expr;
      if (kd === "str") [ret, expr] = [req(k) ? "&str" : "Option<&str>", req(k) ? `&self.${k}` : `self.${k}.as_deref()`];
      else if (kd === "obj") [ret, expr] = [req(k) ? `&${r}` : `Option<&${r}>`, req(k) ? `&self.${k}` : `self.${k}.as_ref()`];
      else if (kd === "vec") [ret, expr] = req(k) ? [`&[${rsType(p.items)}]`, `&self.${k}`] : [`Option<&[${rsType(p.items)}]>`, `self.${k}.as_deref()`];
      else [ret, expr] = [rt(k, p), `self.${k}`];
      rs += `\n    pub fn ${k}(&self) -> ${ret} {\n        ${expr}\n    }\n`;
    }
    rs += `}\n\n/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().\npub fn parse_${snake(name)}(s: &str) -> Result<${name}, Error> {\n`;
    rs += `    if s.len() > MAX_DOCUMENT_BYTES {\n        return Err(err("document", "слишком большой"));\n    }\n    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))\n}\n`;
  } else throw new Error(`неподдерживаемое определение ${name}`);
}

const out = [[join(root, "src/generated.ts"), ts], [join(root, "rust/src/generated.rs"), rs]];
if (process.argv.includes("--check")) {
  const stale = out.filter(([f, c]) => !existsSync(f) || readFileSync(f, "utf8") !== c);
  if (stale.length) { console.error("Сгенерированные типы устарели, запустите `node packages/shared-types/gen.mjs`:", stale.map(([f]) => f).join(", ")); process.exit(1); }
  console.log("shared-types: сгенерированные типы актуальны");
} else for (const [f, c] of out) writeFileSync(f, c);
