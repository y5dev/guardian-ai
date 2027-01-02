# apps/desktop — десктопное приложение

Tauri v2 + React/TypeScript (Vite), стек — [ADR 0001](../../docs/adr/0001-desktop-stack-tauri-react.md). UI, уведомления, показ рекомендаций и запрос явного согласия; работает от
обычного пользователя и меняет систему только через службу ([agent](../../agent/README.md)).
Сейчас: Dashboard (Security Score, статус компонентов, топ‑5 проблем с «почему» и рекомендацией из `rules-engine/explanations/ru.json`, первая проверка без учётной записи, прогресс и отмена, «Следующий шаг» — только совет из ru.json; пока отчёта нет, честно «проверка ещё не выполнялась»), Отчёт и Настройки (заглушки), команды `service_status`, `latest_report`, `rescan`, `cancel_scan` — состояние службы, отчёт и ход проверки по
защищённому IPC ([packages/ipc](../../packages/ipc/README.md)); служба не ответила или не прошла проверку — «состояние
неизвестно». Команды отчёта возвращают `{state, progress?, report?}`: отчёт — только после проверки в Rust
(`parse_ipc_response` + `report_info`) и повторной сериализации; UI дополнительно проверяет форму и показывает прежний
отчёт с датой, если новая проверка отменена, упала или идёт (`src/service.ts`: `step`). Проверка общая для компьютера:
её может запустить или отменить другой пользователь; после отменённой следующую отменить нельзя (кнопки нет).

## Только обычные права (УГ-21)

`run()` сначала проверяет токен процесса (`guardian_ipc::elevation`, общая с CLI) и только потом собирает Tauri. Права
администратора, выключенный UAC или непрочитанный токен — сообщение (`src/startup.rs`) и выход: нет ни окна, ни связи со
службой. В dev то же самое: `npx tauri dev` запускайте из обычного терминала.

## Безопасность WebView (УГ-18)

- Строгая CSP в `src-tauri/tauri.conf.json`: `default-src 'self'`, без `unsafe-*` и удалённых источников.
- Только локально собранный фронтенд (`dist`); внешняя навигация и `window.open` блокируются в ядре (`src/lib.rs`, `src/nav.rs`); окно создаётся в коде.
- Capabilities — разрешения `allow-service-status`, `allow-latest-report`, `allow-rescan`, `allow-cancel-scan` только для окна `main`; плагинов shell/fs/http/open нет.
- **Isolation pattern** (`app.security.pattern`, фича `isolation` у `tauri` и `tauri-build`): каждое сообщение UI → ядро
  проходит хук `isolation/index.js` в изолированном iframe — пропускаются только команды из перечня и без аргументов
  (тест `src/isolation.test.ts`). Перечень команд — в `build.rs`, `capabilities/default.json` и хуке одновременно.
- Недоверенные строки — только текстом JSX, без `dangerouslySetInnerHTML` (ESLint `react/no-danger` = error в CI + тест).
- Devtools: cargo-фича `devtools` не включена, в release-сборке выключены.

## Стенд состояний (только dev)

`npm run dev` → <http://localhost:1420/preview.html>: экраны с выдуманными отчётами (`src/fixtures.ts`) без службы и Tauri; состояние —
переключателем или якорем (`#risk`). В `vite build` не входит (тест `src/preview.test.tsx`). Экран ИИ-отчёта (`src/ai.tsx`, якоря `#ai…`) есть только на стенде: команды IPC для запроса отчёта пока нет.

## Команды

```
npm ci --ignore-scripts && npm run build && npm test   # фронтенд
npx tauri dev                                           # запуск окна (нужны MSVC и WebView2)
cd src-tauri && cargo test --locked                     # Rust-часть (на Windows)
```

Всё это выполняет `bash init.sh` (Rust-часть Tauri — в CI на Windows или локально с `GUARDIAN_DESKTOP_RUST=1`).
