// Порты ядра. Ядро не импортирует API Workers (ADR 0002, «Переносимость»): всё платформенное — в src/platform.
export interface Config {
  maxBodyBytes: number;
  /** Секрет сервера: выводит секреты устройств и хеши в D1 (ADR 0004). Смена ключа отзывает все учётные данные. */
  tokenHashKey: string;
  /** Минимальная версия агента "x.y.z"; ниже — 426. Версия проверяется и не сохраняется. */
  minAgentVersion: string;
  /**
   * Секрет сервера: seed Ed25519 (64 hex) для подписи статуса доступа (T-0043). Открытый ключ встроен в службу.
   * null — секрет не задан или негоден: тогда только /v1/access отвечает 500 config, остальные маршруты работают.
   */
  statusKey: string | null;
  /** Открытые ключи владельца для ключей доступа (T-0043, core/access.ts GRANT_KEYS); в тестах — тестовый. */
  grantKeys: string[];
}

/** Хранилище D1: только хеш токена + срок и одноразовое значение + отметка (решение владельца, #35). */
export interface TokenStore {
  add(hash: string, expiresAt: number): Promise<void>;
  isValid(hash: string, now: number): Promise<boolean>;
  /** Атомарно: новый хеш появляется, только если старый ещё действовал; старый удаляется. */
  replace(oldHash: string, newHash: string, expiresAt: number, now: number): Promise<boolean>;
  remove(hash: string): Promise<void>;
  purgeExpired(now: number): Promise<void>;
  /** Удаляет одноразовые значения с отметкой старше `oldest`. */
  purgeNonces(oldest: number): Promise<void>;
  /** false — значение уже было (повтор). Заодно удаляет значения с отметкой старше `oldest`. */
  useNonce(nonce: string, ts: number, oldest: number): Promise<boolean>;
}

/** true — запрос в пределах лимита. Ключ — непрозрачная строка (хеш адреса или токена), не сохраняется. */
export type Limiter = (key: string) => Promise<boolean>;

/**
 * Порт поставщика модели (T-0032, T-0158): платформенно-независим, провайдер меняется заменой адаптера. Возвращает
 * сырой текст ответа — это недоверенный ввод, его проверяет checkModelReply. Инструментов и доступа к сети у модели нет.
 * Реального адаптера пока нет (провайдер не выбран владельцем): без него маршрут отвечает 503.
 *
 * Обязанности адаптера: передать поставщику `maxTokens` (max_tokens) и `signal` (в fetch); читать тело ответа не
 * дальше `maxReplyBytes`; не писать в журнал (console и прочее) ни запрос, ни ответ, ни текст ошибки поставщика.
 * Ядро не доверяет адаптеру: само не ждёт дольше времени ожидания и отклоняет ответ больше предела до разбора.
 */
export type ModelProvider = (prompt: ModelPrompt, limits: ModelLimits) => Promise<string>;

/** Пределы одного вызова модели (core/report.ts, MODEL_LIMITS). */
export interface ModelLimits {
  /** Предел токенов ответа у поставщика: ограничивает цену одного вызова. */
  maxTokens: number;
  /** Предел размера текста ответа в байтах UTF-8. */
  maxReplyBytes: number;
  /** Срабатывает по истечении времени ожидания: адаптер прекращает запрос. */
  signal: AbortSignal;
}

/** Что получает поставщик модели: инструкции и данные раздельно (адаптер кладёт их в разные роли). Инструментов нет. */
export interface ModelPrompt {
  instructions: string;
  data: string;
}

/** Строка журнала приложения: только поля из этого списка, ничего из запроса. */
export interface LogLine {
  route: string;
  status: number;
  durationMs: number;
  requestId: string;
}

export type LogSink = (line: LogLine) => void;
