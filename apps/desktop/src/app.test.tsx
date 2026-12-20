import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { Dashboard, Report, Settings } from "./pages";

describe("страницы-заглушки", () => {
  it("рендерят заголовки", () => {
    expect(renderToStaticMarkup(<Dashboard serviceStatus="x" />)).toContain("Dashboard");
    expect(renderToStaticMarkup(<Report />)).toContain("Отчёт");
    expect(renderToStaticMarkup(<Settings />)).toContain("Настройки");
  });

  it("недоверенная строка выводится как текст, не как HTML", () => {
    const html = renderToStaticMarkup(<Dashboard serviceStatus={'<img src=x onerror=alert(1)>'} />);
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;img");
  });
});

describe("УГ-18: исходники фронтенда", () => {
  it("не используют dangerouslySetInnerHTML, innerHTML и eval", () => {
    for (const f of ["App.tsx", "pages.tsx", "service.ts", "main.tsx"]) {
      const src = readFileSync(new URL(`./${f}`, import.meta.url), "utf8");
      expect(src).not.toMatch(/dangerouslySetInnerHTML|innerHTML|\beval\(|new Function/);
    }
  });
});
