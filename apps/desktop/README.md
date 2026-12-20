# apps/desktop — десктопное приложение

Tauri v2 + React/TypeScript (Vite), стек — [ADR 0001](../../docs/adr/0001-desktop-stack-tauri-react.md). UI, уведомления, показ рекомендаций и запрос явного согласия; работает от
обычного пользователя и меняет систему только через службу ([agent](../../agent/README.md)).
Сейчас — каркас: страницы Dashboard, Отчёт, Настройки (заглушки) и команда-заглушка `service_status`.

## Безопасность WebView (УГ-18)

- Строгая CSP в `src-tauri/tauri.conf.json`: `default-src 'self'`, без `unsafe-*` и удалённых источников.
- Только локально собранный фронтенд (`dist`); внешняя навигация и `window.open` блокируются в ядре (`src/lib.rs`, `src/nav.rs`); окно создаётся в коде.
- Capabilities — одно разрешение `allow-service-status`; плагинов shell/fs/http/open нет.
- Недоверенные строки — только текстом JSX, без `dangerouslySetInnerHTML` (ESLint `react/no-danger` = error в CI + тест).
- Devtools: cargo-фича `devtools` не включена, в release-сборке выключены.

## Команды

```
npm ci --ignore-scripts && npm run build && npm test   # фронтенд
npx tauri dev                                           # запуск окна (нужны MSVC и WebView2)
cd src-tauri && cargo test --locked                     # Rust-часть (на Windows)
```

Всё это выполняет `bash init.sh` (Rust-часть Tauri — в CI на Windows или локально с `GUARDIAN_DESKTOP_RUST=1`).
