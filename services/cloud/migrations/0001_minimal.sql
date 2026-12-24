-- Минимум данных (ADR 0002): только хеши токенов устройств и одноразовые значения против повтора.
-- Событий, отчётов, аккаунтов, IP и request.cf в базе нет и быть не должно. Обычный SQL (SQLite/PostgreSQL-совместимый).
CREATE TABLE device_tokens (
  token_hash TEXT PRIMARY KEY NOT NULL, -- SHA-256 токена, hex; сам токен не хранится
  created_at INTEGER NOT NULL           -- unix-секунды
);

CREATE TABLE used_nonces (
  nonce_hash TEXT PRIMARY KEY NOT NULL, -- SHA-256 одноразового значения, hex
  expires_at INTEGER NOT NULL           -- unix-секунды; после срока строку можно удалить
);
CREATE INDEX used_nonces_expires_at ON used_nonces (expires_at);
