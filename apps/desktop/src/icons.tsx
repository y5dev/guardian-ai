import type { ReactNode } from "react";

// Собственный набор (T-0126): контур currentColor, поле 24×24, толщина 1.75 как в макете docs/design/visual.jpg.
// Один <path> на иконку. Добавлять только то, что реально нужно экрану.
const SHIELD = "M12 3 4.5 6v5.5c0 4.5 3 8 7.5 9.5 4.5-1.5 7.5-5 7.5-9.5V6Z";
const CIRCLE = "M3 12a9 9 0 1 0 18 0a9 9 0 1 0-18 0";

const PATHS = {
  home: "M3 11 12 3.5 21 11M5.5 9.5V20h13V9.5M10 20v-6h4v6",
  report: "M6 3h8l5 5v13H6ZM14 3v5h5M9 13h7M9 17h7",
  journal: "M9 6h11M9 12h11M9 18h11M4 6h.01M4 12h.01M4 18h.01",
  settings:
    "M10.3 3h3.4l.5 2.6 1.6.9 2.5-.9 1.7 3-2 1.7v1.9l2 1.7-1.7 3-2.5-.9-1.6.9-.5 2.6h-3.4l-.5-2.6-1.6-.9-2.5.9-1.7-3 2-1.7v-1.9l-2-1.7 1.7-3 2.5.9 1.6-.9ZM9 12a3 3 0 1 0 6 0a3 3 0 1 0-6 0",
  shield: SHIELD,
  "shield-check": `${SHIELD}M8.5 11.8l2.4 2.4 4.6-4.6`,
  scan: "M4 10.5a6.5 6.5 0 1 0 13 0a6.5 6.5 0 1 0-13 0M15.2 15.2 20.5 20.5",
  refresh: "M4 12a8 8 0 0 1 13.7-5.6L20 8.7M20 4v4.7h-4.7M20 12a8 8 0 0 1-13.7 5.6L4 15.3M4 20v-4.7h4.7",
  clock: `${CIRCLE}M12 7v5l3.5 2`,
  "check-circle": `${CIRCLE}M8 12.2l2.7 2.7L16 9.6`,
  warning: "M12 4 2.5 20h19ZM12 10v4.5M12 17.3h.01",
  info: `${CIRCLE}M12 11v5.5M12 7.5h.01`,
  lock: "M5 11h14v10H5ZM8 11V7.5a4 4 0 0 1 8 0V11M12 15v2",
  // брандмауэр / сеть: кирпичная стена
  network: "M3 5h18v14H3ZM3 9.7h18M3 14.3h18M12 5v4.7M8 9.7v4.6M16 9.7v4.6M12 14.3V19",
  chevron: "M9 5l7 7-7 7",
  close: "M6 6l12 12M18 6 6 18",
};

export type IconName = keyof typeof PATHS;

// Декоративная: смысл всегда передаёт соседний текст.
function Svg({ size, children }: { size: number; children: ReactNode }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      {children}
    </svg>
  );
}

export function Icon({ name, size = 24 }: { name: IconName; size?: number }) {
  return (
    <Svg size={size}>
      <path d={PATHS[name]} />
    </Svg>
  );
}

// Временный логотип Guardian: щит с «G». Заменить, если у владельца есть свой.
const SHIELD_MARK = {
  ok: "M44 60l11 11 22-24",
  attention: "M60 40v24M60 77v1",
  risk: "M47 47l26 26M73 47l-26 26",
  unknown: "M50 50c0-13 20-13 20 0 0 8-10 8-10 17M60 79v1",
};

/** Иллюстрация блока итога. Декоративная: смысл — в заголовке рядом; цвет задаёт класс tone-* (styles.css). */
export function Shield({ tone }: { tone: keyof typeof SHIELD_MARK }) {
  return (
    <svg
      className={`shield tone-${tone}`}
      viewBox="0 0 120 140"
      fill="none"
      stroke="currentColor"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <g strokeWidth="1">
        <ellipse cx="60" cy="122" rx="56" ry="14" opacity="0.25" />
        <ellipse cx="60" cy="122" rx="40" ry="9" opacity="0.45" />
        <ellipse cx="60" cy="122" rx="24" ry="5" opacity="0.7" />
      </g>
      <path d="M60 8l42 15v34c0 30-18 49-42 59C36 106 18 87 18 57V23z" fill="currentColor" fillOpacity="0.16" strokeWidth="4" />
      <path d={SHIELD_MARK[tone]} strokeWidth="8" />
    </svg>
  );
}

export function Logo({ size = 32 }: { size?: number }) {
  return (
    <Svg size={size}>
      <path d={SHIELD} />
      <path d="M14.8 9.3a3.7 3.7 0 1 0 .9 2.7h-3.2" />
    </Svg>
  );
}
