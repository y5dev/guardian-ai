// Гейт статической страницы site/ (T-0178): без внешних запросов, сбора данных и скачивания; картинки с alt;
// контраст WCAG AA в светлой и тёмной темах.
// Лежит здесь, а не рядом со страницей: `npm test` этого пакета уже входит в init.sh.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';

const site = new URL('../../../site/', import.meta.url);
const html = readFileSync(new URL('index.html', site), 'utf8');
const css = readFileSync(new URL('style.css', site), 'utf8');

test('нет внешних адресов, скриптов, форм и ссылок на скачивание', () => {
  for (const text of [html, css]) assert.doesNotMatch(text, /https?:|["'(]\/\/|@import/i);
  assert.doesNotMatch(html, /<(script|form|input|button|iframe|object|embed|base)\b|http-equiv=["']?refresh|\btarget\s*=|\son\w+=|\bdownload\b|\.msi\b/i);
  const csp = html.match(/http-equiv="Content-Security-Policy" content="([^"]*)"/)?.[1];
  assert.equal(csp, "default-src 'none'; img-src 'self'; style-src 'self'; base-uri 'none'; form-action 'none'");
});

test('локальные ссылки и якоря существуют', () => {
  for (const [, url] of html.matchAll(/(?:href|src)="([^"]*)"/g)) {
    if (url.startsWith('#')) assert.ok(html.includes(`id="${url.slice(1)}"`), url);
    else assert.ok(existsSync(new URL(url, site)), url);
  }
});

test('у изображений есть alt и размеры', () => {
  const images = html.match(/<img\b[^>]*>/g) ?? [];
  assert.ok(images.length > 0);
  for (const img of images) for (const attr of [/alt="[^"]{20,}"/, /width="\d+"/, /height="\d+"/]) assert.match(img, attr);
});

test('пометки и заглушки на месте, цен и обещаний нет', () => {
  for (const s of ['Установщик ещё не выпущен', 'Личной поддержки нет', 'ОПЕРАТОР ДАННЫХ', 'CISA', 'NVD', 'По умолчанию выключено']) assert.ok(html.includes(s), s);
  assert.doesNotMatch(html, /₽|\$\d|€|\bруб|стоимост|подписк[аи] за|100\s?%|полная защита|гарантированн|заменяет антивирус(?!\?)/i);
});

const theme = (block) => Object.fromEntries([...block.matchAll(/--([\w-]+):\s*(#[0-9a-f]{6})\b/gi)].map((m) => [m[1], m[2]]));
const luminance = (hex) =>
  [1, 3, 5]
    .map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4))
    .reduce((sum, c, i) => sum + c * [0.2126, 0.7152, 0.0722][i], 0);
const ratio = (a, b) => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};

test('контраст не ниже WCAG AA в обеих темах, фокус виден', () => {
  const [light, dark] = css.split('@media (prefers-color-scheme: dark)');
  assert.ok(dark, 'есть тёмная тема');
  for (const t of [theme(light), { ...theme(light), ...theme(dark.split('\n}')[0]) }]) {
    for (const bg of [t.bg, t.surface]) {
      for (const fg of [t.text, t.muted, t.accent]) assert.ok(ratio(fg, bg) >= 4.5, `${fg} на ${bg}`);
      assert.ok(ratio(t.focus, bg) >= 3, `фокус ${t.focus} на ${bg}`);
    }
  }
  assert.match(css, /:focus-visible\s*{[^}]*outline:\s*3px solid var\(--focus\)/);
});
