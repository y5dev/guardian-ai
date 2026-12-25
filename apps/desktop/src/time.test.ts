import { describe, expect, it } from "vitest";
import { formatReportTime } from "./report";

// Даты строим в местном времени, чтобы тест не зависел от часового пояса машины.
const at = (...a: [number, number, number, number, number]) => new Date(...a).toISOString();
const now = new Date(2026, 11, 24, 0, 30);

describe("время отчёта", () => {
  it("сегодня и вчера — со временем", () => {
    expect(formatReportTime(at(2026, 11, 24, 0, 5), now)).toBe("сегодня, 00:05");
    expect(formatReportTime(at(2026, 11, 23, 23, 59), now)).toBe("вчера, 23:59");
    // Вчера через границу месяца и года.
    expect(formatReportTime(at(2026, 11, 31, 9, 0), new Date(2027, 0, 1, 8, 0))).toBe("вчера, 09:00");
  });

  it("давно — дата", () => {
    expect(formatReportTime(at(2026, 11, 22, 23, 59), now)).toBe("22.12.2026");
    expect(formatReportTime(at(2025, 11, 24, 0, 5), now)).toBe("24.12.2025");
  });

  it("неразборчивая строка — безопасный текст, а не Invalid Date и не сама строка", () => {
    for (const s of ["", "вчера", "1", "<img src=x>", "2026-99-99T99:99:99Z", "Mon 2026"])
      expect(formatReportTime(s, now)).toBe("неизвестной даты");
  });
});
