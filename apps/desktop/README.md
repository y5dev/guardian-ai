# apps/desktop — десктопное приложение

Tauri v2 + React/TypeScript (Vite), стек — [ADR 0001](../../docs/adr/0001-desktop-stack-tauri-react.md). UI, уведомления, показ рекомендаций и запрос явного согласия; работает от
обычного пользователя и меняет систему только через службу ([agent](../../agent/README.md)).
Сейчас: Dashboard (Security Score, статус компонентов, топ‑5 проблем с «почему» и рекомендацией из `rules-engine/explanations/ru.json`, повторная проверка; пока служба не строит отчёт, честно «проверка ещё не выполнялась»), Отчёт и Настройки (заглушки), команды `service_status`, `latest_report`, `rescan` — состояние службы по
защищённому IPC ([packages/ipc](../../packages/ipc/README.md)); служба не ответила или не прошла проверку — «состояние
неизвестно».

## Безопасность WebView (УГ-18)

- Строгая CSP в `src-tauri/tauri.conf.json`: `default-src 'self'`, без `unsafe-*` и удалённых источников.
- Только локально собранный фронтенд (`dist`); внешняя навигация и `window.open` блокируются в ядре (`src/lib.rs`, `src/nav.rs`); окно создаётся в коде.
- Capabilities — разрешения `allow-service-status`, `allow-latest-report`, `allow-rescan` только для окна `main`; плагинов shell/fs/http/open нет.
- **Isolation pattern** (`app.security.pattern`, фича `isolation` у `tauri` и `tauri-build`): каждое сообщение UI → ядро
  проходит хук `isolation/index.js` в изолированном iframe — пропускаются только команды из перечня и без аргументов
  (тест `src/isolation.test.ts`). Перечень команд — в `build.rs`, `capabilities/default.json` и хуке одновременно.
- Недоверенные строки — только текстом JSX, без `dangerouslySetInnerHTML` (ESLint `react/no-danger` = error в CI + тест).
- Devtools: cargo-фича `devtools` не включена, в release-сборке выключены.

## Команды

```
npm ci --ignore-scripts && npm run build && npm test   # фронтенд
npx tauri dev                                           # запуск окна (нужны MSVC и WebView2)
cd src-tauri && cargo test --locked                     # Rust-часть (на Windows)
```

Всё это выполняет `bash init.sh` (Rust-часть Tauri — в CI на Windows или локально с `GUARDIAN_DESKTOP_RUST=1`).
