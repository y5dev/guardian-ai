-- T-0030: индексы для удаления истёкших строк без полного прохода по таблицам (ревью PR #226). Новых данных нет.
-- Обычный SQL (SQLite/PostgreSQL-совместимый).
CREATE INDEX device_tokens_expires_at ON device_tokens (expires_at);
CREATE INDEX request_nonces_ts ON request_nonces (ts);
