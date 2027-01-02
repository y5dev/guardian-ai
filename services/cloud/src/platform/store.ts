// Хранилище токенов и одноразовых значений на D1. Обычный SQL (SQLite/PostgreSQL), без особенностей D1.
import type { TokenStore } from "../core/types.js";

/** Запросы очистки — отдельно: тест проверяет по EXPLAIN QUERY PLAN, что они идут по индексам (0003). */
export const PURGE_TOKENS = "DELETE FROM device_tokens WHERE expires_at <= ?";
export const PURGE_NONCES = "DELETE FROM request_nonces WHERE ts < ?";

export function d1Store(db: D1Database): TokenStore {
  return {
    async add(hash, expiresAt) {
      await db.prepare("INSERT INTO device_tokens (token_hash, expires_at) VALUES (?, ?)").bind(hash, expiresAt).run();
    },
    async isValid(hash, now) {
      return (await db.prepare("SELECT 1 AS ok FROM device_tokens WHERE token_hash = ? AND expires_at > ?").bind(hash, now).first()) !== null;
    },
    async replace(oldHash, newHash, expiresAt, now) {
      // batch — одна транзакция: при гонке двух ротаций одним токеном новый токен получит только одна.
      const [ins] = await db.batch([
        db.prepare("INSERT INTO device_tokens (token_hash, expires_at) SELECT ?, ? WHERE EXISTS (SELECT 1 FROM device_tokens WHERE token_hash = ? AND expires_at > ?)").bind(newHash, expiresAt, oldHash, now),
        db.prepare("DELETE FROM device_tokens WHERE token_hash = ?").bind(oldHash),
      ]);
      return ins.meta.changes === 1;
    },
    async remove(hash) {
      await db.prepare("DELETE FROM device_tokens WHERE token_hash = ?").bind(hash).run();
    },
    async purgeExpired(now) {
      await db.prepare(PURGE_TOKENS).bind(now).run();
    },
    async purgeNonces(oldest) {
      await db.prepare(PURGE_NONCES).bind(oldest).run();
    },
    async useNonce(nonce, ts, oldest) {
      const [, ins] = await db.batch([
        db.prepare(PURGE_NONCES).bind(oldest),
        db.prepare("INSERT INTO request_nonces (nonce, ts) VALUES (?, ?) ON CONFLICT (nonce) DO NOTHING").bind(nonce, ts),
      ]);
      return ins.meta.changes === 1;
    },
  };
}
