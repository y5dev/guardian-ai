# agent — Windows-служба (локальное ядро)

Читает состояние встроенной защиты Windows штатными API, строит локальный профиль безопасности и содержит
детерминированный модуль действий. Единственное место, которое меняет систему. См.
[docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md), раздел «Windows-служба».

Язык: Rust (Cargo-воркспейс в корне). Проверка: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`
(входит в `bash init.sh`). Сейчас — каркас без логики.
