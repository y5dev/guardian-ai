// Обновления программы (T-0117, ADR 0003 пункты 8–9): вопрос о проверке при первом запуске, настройка и установка.
// Согласие хранит служба, записывает помощник после окна UAC; здесь — только то, что пользователь уже ответил.
import { useCallback, useEffect, useState } from "react";
import { Confirmed } from "./privacy";
import { type FixReply, updateAction, type Updates, updateStatus } from "./service";

/** Вопрос задан и получил ответ — больше не спрашиваем (настройка окна этой учётной записи). */
const ASKED = "guardian.updates.asked";
const asked = () => {
  try {
    return localStorage.getItem(ASKED) !== null;
  } catch {
    return false;
  }
};
const remember = () => {
  try {
    localStorage.setItem(ASKED, "1");
  } catch {
    // Хранилище недоступно: спросим снова, сама проверка без согласия всё равно не идёт.
  }
};

const NOT_CHECKED = "Обновления не проверяются: запросов нет.";
const WHAT =
  "Служба раз в сутки запрашивает на GitHub файлы выпуска и, если есть новая версия Guardian, скачивает её. GitHub " +
  "видит ваш IP-адрес, время запроса и имя программы (GuardianAI); версия программы и сведения о компьютере не " +
  "отправляются. Установка — только после вашего разрешения на каждое обновление. В этой сборке ключей выпуска ещё нет, " +
  "поэтому запросов нет даже с разрешением.";

function consentText(on: boolean, r: FixReply): string {
  switch (r) {
    case "done":
    case "already_done":
      return on ? "Проверка обновлений разрешена." : "Проверка обновлений запрещена: новых запросов не будет.";
    case "cancelled":
      return "Вы отказали в окне Windows — ничего не изменено.";
    case "not_started":
      return "Помощник Guardian не запустился (возможно, установка повреждена). Ничего не изменено.";
    case "no_permission":
      return "Не хватило прав администратора. Ничего не изменено.";
    case "too_often":
      return "Слишком часто. Ничего не изменено — попробуйте чуть позже.";
    default:
      return "Не удалось подтвердить результат — посмотрите состояние в «Настройках».";
  }
}

function installText(r: FixReply): string {
  switch (r) {
    case "done":
      return "Установка запущена: дальше идёт окно Windows Installer.";
    case "cancelled":
      return "Вы отказали в окне Windows — обновление не установлено.";
    case "not_started":
      return "Установка не запустилась (возможно, установка Guardian повреждена). Ничего не изменено.";
    case "too_often":
      return "Слишком часто. Ничего не изменено — попробуйте чуть позже.";
    case "failed":
      return "Установка не началась. Прежняя версия не изменена.";
    default:
      return "Не удалось подтвердить результат — проверьте версию внизу окна после установки.";
  }
}

function useUpdates() {
  // `undefined` — ещё спрашиваем, `null` — служба не ответила.
  const [status, setStatus] = useState<Updates | null>();
  const reload = useCallback(() => updateStatus().then(setStatus), []);
  useEffect(() => {
    void reload();
  }, [reload]);
  return [status, reload] as const;
}

/** Смена согласия: окно UAC → итог → свежее состояние. */
function useConsent(reload: () => Promise<void>) {
  const [step, setStep] = useState<{ running: boolean; text: string }>();
  const change = (on: boolean) => {
    remember();
    setStep({ running: true, text: "Ждём ответа в окне Windows…" });
    void updateAction(on ? "update_checks_on" : "update_checks_off").then(async (reply) => {
      setStep({ running: false, text: consentText(on, reply) });
      await reload();
    });
  };
  return [step, change, setStep] as const;
}

/** Согласие на каждое обновление отдельно: кнопка → «Установить» → окно UAC. */
function Install({ version }: { version: string }) {
  return (
    <>
      <p>
        <strong>Доступно обновление Guardian {version}.</strong>
      </p>
      <Confirmed
        button="Установить обновление…"
        label="Подтверждение установки"
        confirm="Установить"
        running="Ждём ответа в окне Windows и проверяем обновление…"
        run={() => updateAction("update_install")}
        text={installText}
      >
        <p>
          Windows спросит разрешение администратора. Перед установкой Guardian заново проверит подписи и издателя; без
          вашего разрешения ничего не ставится.
        </p>
      </Confirmed>
    </>
  );
}

/** Главная: один раз вопрос о проверке; дальше — только ответ на него и доступное обновление. */
export function UpdateNotice() {
  const [status, reload] = useUpdates();
  const [step, change, setStep] = useConsent(reload);
  const [answered, setAnswered] = useState(asked);
  const ask = !answered && status?.on === false;
  const version = status?.on ? status.version : undefined;
  if (!ask && !step && !version) return null;
  return (
    <section aria-labelledby="update-notice-h">
      <h2 id="update-notice-h">{ask ? "Разрешить проверку обновлений?" : "Обновления Guardian"}</h2>
      {ask && (
        <>
          <p>{WHAT} Изменить ответ можно в «Настройках».</p>
          <p>
            <button
              type="button"
              className="primary"
              onClick={() => {
                setAnswered(true);
                change(true);
              }}
            >
              Разрешить…
            </button>{" "}
            <button
              type="button"
              onClick={() => {
                remember();
                setAnswered(true);
                setStep({ running: false, text: `${NOT_CHECKED} Включить проверку можно в «Настройках».` });
              }}
            >
              Не разрешать
            </button>
          </p>
        </>
      )}
      {step && (
        <p role="status" aria-live="polite">
          {step.text}
        </p>
      )}
      {version && <Install version={version} />}
    </section>
  );
}

export function UpdateSettings() {
  const [status, reload] = useUpdates();
  const [step, change] = useConsent(reload);
  const on = status === null ? null : status?.on;
  return (
    <section aria-labelledby="updates-h">
      <h2 id="updates-h">Обновления Guardian</h2>
      <p>{WHAT} По умолчанию проверка выключена.</p>
      <p role="status">
        {status === undefined
          ? "Узнаём состояние…"
          : status === null
            ? "Служба недоступна — проверяются ли обновления, неизвестно."
            : !status.on
              ? NOT_CHECKED
              : status.result === "up_to_date"
                ? "Проверка разрешена. Установлена последняя версия."
                : status.result === "available"
                  ? "Проверка разрешена."
                  : "Проверка разрешена. Проверенных сведений о новой версии пока нет."}
      </p>
      {/* Служба не ответила — запретить всё равно можно: отзыв от неё не зависит. */}
      <p>
        {on === false && (
          <button type="button" disabled={step?.running} onClick={() => change(true)}>
            Разрешить проверку…
          </button>
        )}
        {(on === true || on === null) && (
          <button type="button" disabled={step?.running} onClick={() => change(false)}>
            Запретить проверку…
          </button>
        )}
      </p>
      <p className="muted">Windows спросит разрешение администратора: настройка действует для всего компьютера.</p>
      {step && (
        <p role="status" aria-live="polite">
          {step.text}
        </p>
      )}
      {status?.on && status.version && <Install version={status.version} />}
    </section>
  );
}
