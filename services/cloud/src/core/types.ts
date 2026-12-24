// Порты ядра. Ядро не импортирует API Workers (ADR 0002, «Переносимость»): всё платформенное — в src/platform.
export interface Config {
  maxBodyBytes: number;
}

/** Строка журнала приложения: только поля из этого списка, ничего из запроса. */
export interface LogLine {
  route: string;
  status: number;
  durationMs: number;
  requestId: string;
}

export type LogSink = (line: LogLine) => void;
