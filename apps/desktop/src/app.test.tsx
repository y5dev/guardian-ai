import { readdirSync, readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { Dashboard, Report, Settings } from "./pages";
import { describeService } from "./service";

const view = (text: string) => ({ text, alarm: false });

describe("страницы-заглушки", () => {
  it("рендерят заголовки", () => {
    expect(renderToStaticMarkup(<Dashboard service={view("x")} load={{ kind: "none" }} />)).toContain("Dashboard");
    expect(renderToStaticMarkup(<Report service={view("x")} load={{ kind: "none" }} />)).toContain("Отчёт");
    expect(renderToStaticMarkup(<Settings />)).toContain("Настройки");
  });

  it("недоверенная строка выводится как текст, не как HTML", () => {
    const html = renderToStaticMarkup(<Dashboard service={view("<img src=x onerror=alert(1)>")} load={{ kind: "none" }} />);
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;img");
  });
});

describe("состояние службы", () => {
  it("захват канала (УГ-02) — тревога, а не «недоступна»", () => {
    const foreign = describeService("foreign");
    expect(foreign.alarm).toBe(true);
    expect(foreign.text).toMatch(/^тревога/);
    // Честно про оба случая: захват канала и отказ службы по учётной записи (DACL только SYSTEM).
    expect(foreign.text).toContain("посторонней программой");
    expect(foreign.text).toContain("не распознала вашу учётную запись");
    const html = renderToStaticMarkup(<Dashboard service={foreign} load={{ kind: "none" }} />);
    // role="alert" теперь один — в строке состояния (shell.test.tsx, T-0129).
    expect(html).toContain('class="alarm"');
  });

  it("служба не запущена или неизвестный код — нейтрально, без тревоги", () => {
    for (const code of ["unavailable", "", "FOREIGN", null, undefined, 1, {}]) {
      expect(describeService(code)).toEqual({ text: "недоступна — состояние неизвестно", alarm: false });
    }
    expect(describeService("running")).toEqual({ text: "работает", alarm: false });
    expect(renderToStaticMarkup(<Dashboard service={describeService("unavailable")} load={{ kind: "none" }} />)).not.toContain("alert");
  });
});

describe("УГ-18: исходники фронтенда", () => {
  it("не используют dangerouslySetInnerHTML, innerHTML и eval", () => {
    const files = readdirSync(new URL(".", import.meta.url), { recursive: true, encoding: "utf8" })
      .filter((f) => /\.[cm]?[jt]sx?$/.test(f) && !/\.test\.tsx?$/.test(f));
    expect(files).toContain("App.tsx");
    for (const f of files) {
      const src = readFileSync(new URL(`./${f.replaceAll("\\", "/")}`, import.meta.url), "utf8");
      expect(src).not.toMatch(/dangerouslySetInnerHTML|innerHTML|\beval\(|new Function/);
    }
  });
});
