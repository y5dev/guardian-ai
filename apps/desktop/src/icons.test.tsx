import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { Icon, type IconName, Logo } from "./icons";

// Record требует все имена IconName и не пускает лишние — перечень не разойдётся с компонентом (проверяет tsc).
const names = Object.keys({
  home: 0, report: 0, journal: 0, settings: 0, shield: 0, "shield-check": 0, scan: 0, refresh: 0,
  clock: 0, "check-circle": 0, warning: 0, info: 0, lock: 0, network: 0, chevron: 0, close: 0,
} satisfies Record<IconName, 0>) as IconName[];

describe("иконки (T-0126)", () => {
  it.each(names)("%s — декоративный контурный svg 24×24", (name) => {
    const html = renderToStaticMarkup(<Icon name={name} />);
    expect(html).toMatch(/^<svg[^>]*aria-hidden="true"/);
    expect(html).toContain('focusable="false"');
    expect(html).toContain('viewBox="0 0 24 24"');
    expect(html).toContain('stroke="currentColor"');
    expect(html).toContain('fill="none"');
    expect(html).toMatch(/<path d="M/);
  });

  it("размер задаётся пропом, по умолчанию 24", () => {
    expect(renderToStaticMarkup(<Icon name="home" />)).toContain('width="24" height="24"');
    expect(renderToStaticMarkup(<Icon name="home" size={16} />)).toContain('width="16" height="16"');
  });

  it("логотип — тоже декоративный svg", () => {
    expect(renderToStaticMarkup(<Logo />)).toMatch(/^<svg[^>]*aria-hidden="true"/);
  });

  it("неизвестное имя не компилируется", () => {
    // @ts-expect-error — перечень закрыт; если тип расширят до string, tsc упадёт здесь
    void (<Icon name="unknown" />);
  });
});
