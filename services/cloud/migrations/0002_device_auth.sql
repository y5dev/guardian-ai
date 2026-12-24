-- T-0030 (ADR 0004). Решение владельца (#35): рядом с хешем токена — только срок действия, у одноразового значения —
-- только отметка времени. Ничего сверх: ни имени компьютера, ни IP, ни версии Windows, ни идентификаторов пользователя.
-- Обычный SQL (SQLite/PostgreSQL-совместимый).
ALTER TABLE device_tokens ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0; -- секунды Unix; 0 = уже истёк

CREATE TABLE request_nonces (
  nonce TEXT PRIMARY KEY NOT NULL, -- 128 бит, hex; одноразовое значение запроса
  ts INTEGER NOT NULL              -- отметка времени запроса, секунды Unix; строки старше окна удаляются
);
