import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const css = readFileSync(new URL("./styles.css", import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
const ROOT = /:root\s*\{[^}]*\}/;
const root = css.match(ROOT)?.[0] ?? "";
const tokens = Object.fromEntries([...root.matchAll(/--([\w-]+):\s*(#[0-9a-f]{6})\s*;/gi)].map((m) => [m[1], m[2]]));

// Относительная яркость и контраст — по формулам WCAG 2.x.
function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(fg: string, bg: string): number {
  for (const t of [fg, bg]) if (!tokens[t]) throw new Error(`в :root нет цвета --${t} в виде #rrggbb`);
  const [hi, lo] = [luminance(tokens[fg]), luminance(tokens[bg])].sort((a, b) => b - a);
  return (hi + 0.05) / (lo + 0.05);
}

const BACKGROUNDS = ["bg", "bg-sidebar", "surface", "surface-raised"];
const TEXTS = ["text", "text-muted", "accent", "accent-2", "ok", "warn", "danger", "info"];

describe("тема: контраст токенов", () => {
  it.each(TEXTS.flatMap((fg) => BACKGROUNDS.map((bg) => [fg, bg])))("--%s на --%s ≥ 4,5:1", (fg, bg) => {
    expect(contrast(fg, bg)).toBeGreaterThanOrEqual(4.5);
  });

  it.each(["accent", "danger"])("текст кнопки на --%s ≥ 4,5:1", (bg) => {
    expect(contrast("on-accent", bg)).toBeGreaterThanOrEqual(4.5);
  });

  // Крупный текст использует цвета состояний, они уже проверены по более строгому порогу.
  it.each(BACKGROUNDS)("рамка фокуса на --%s ≥ 3:1", (bg) => {
    expect(contrast("focus", bg)).toBeGreaterThanOrEqual(3);
  });

  it("вне объявлений токенов цвета заданы только через переменные", () => {
    const rest = css.replace(ROOT, "");
    const values = [...rest.matchAll(/[\w-]+\s*:\s*([^;{}]+)[;}]/g)].map((m) => m[1].replace(/var\([^)]*\)/g, ""));
    const literal = /#[0-9a-f]{3,8}\b|\b(rgba?|hsla?|hwb|lab|lch|oklab|oklch|white|black|red|green|blue|orange|yellow|purple|gr[ae]y)\b/i;
    expect(values.filter((v) => literal.test(v))).toEqual([]);
  });
});
