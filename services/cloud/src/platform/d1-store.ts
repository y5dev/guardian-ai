import type { Store } from "../core/types.js";

export class D1Store implements Store {
  constructor(private db: D1Database) {}

  async consumeNonce(nonceHash: string, nowSec: number, expiresAtSec: number): Promise<boolean> {
    await this.db.prepare("DELETE FROM used_nonces WHERE expires_at <= ?").bind(nowSec).run();
    const r = await this.db
      .prepare("INSERT INTO used_nonces (nonce_hash, expires_at) VALUES (?, ?) ON CONFLICT (nonce_hash) DO NOTHING")
      .bind(nonceHash, expiresAtSec)
      .run();
    return r.meta.changes === 1;
  }
}
