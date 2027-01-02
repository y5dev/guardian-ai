import { useCallback, useEffect, useState, type ReactNode } from "react";
import inventory from "../../../docs/data-inventory.json";
import { Icon } from "./icons";
import { cloudStatus, exportData, forgetDevice, type CloudState, type ExportReply, type ForgetReply } from "./service";

// Экран «Приватность» (T-0044). Перечень данных строится по каталогу docs/data-inventory.json (тот же, что проверяет
// CI), а не по отдельному списку. Что уходит сейчас и положение переключателя — фактическое состояние облака от службы
// (T-0159), а не текст в коде; переключатель его только показывает. Экспорт и удаление — после подтверждения на экране.

type Leaves = "on_consent" | "credential_to_cloud" | "revocation_on_consent" | "never";
const GROUPS: { leaves: Leaves; title: string; note: string }[] = [
  {
    leaves: "on_consent",
    title: "Может уйти только с вашего согласия",
    note: "Отдельные обезличенные события об этом — только если облачная аналитика включена. Её состояние — выше.",
  },
  {
    leaves: "credential_to_cloud",
    title: "Учётные данные для облака",
    note: "Нужны только для обращений к облаку; с именем пользователя и компьютера не связаны.",
  },
  {
    leaves: "revocation_on_consent",
    title: "Только проверка подписи при установке обновления",
    note: "После вашего согласия в окне Windows — запрос списка отзыва к центру сертификации издателя, как у любого установщика. Других данных о вас и о компьютере, кроме IP-адреса, в нём нет.",
  },
  { leaves: "never", title: "Не покидает этот компьютер", note: "Хранится только здесь." },
];

const titles = (l: Leaves) => inventory.entries.filter((e) => e.leaves_device === l).map((e) => e.title);

const CLOUD: Record<CloudState, { sent: string; analytics: string; note: string }> = {
  off: {
    sent: "ничего",
    analytics: "выключена",
    note: "Облачная часть не подключена, данные не покидают устройство. Проверка, оценка и рекомендации работают на этом компьютере без облака.",
  },
  no_consent: {
    sent: "ничего",
    analytics: "выключена",
    note: "Вашего согласия на облако нет, поэтому служба к нему не обращается и устройство в нём не регистрирует. Проверка, оценка и рекомендации работают на этом компьютере без облака.",
  },
  on: {
    sent: "служебные данные",
    analytics: "включена",
    note: "С вашего согласия служба обращается к облаку: передаёт идентификатор устройства, подпись запроса и версию Guardian; облаку, как любому сайту, виден IP-адрес. Чтобы выключить, удалите устройство из облака — кнопка ниже.",
  },
  revoke_pending: {
    sent: "только запрос на отзыв",
    analytics: "выключена",
    note: "Устройство удаляется из облака: служба отправляет только запрос на отзыв учётных данных и ничего другого.",
  },
  unknown: {
    sent: "неизвестно",
    analytics: "состояние неизвестно",
    note: "Не удалось узнать у службы, обращается ли она к облаку. Возможно, служба не запущена.",
  },
};
const CLOUD_LOADING = { sent: "проверяем…", analytics: "проверяем…", note: "Спрашиваем у службы состояние облака." };
/** Как часто перечитывать состояние, пока отзыв не завершён. */
const PENDING_POLL_MS = 10_000;

const FORGET_TEXT: Record<ForgetReply, string> = {
  revoke_pending: "Учётные данные удалены с этого компьютера, согласие снято. Запрос на отзыв в облаке отправляет служба.",
  forgotten: "Готово: учётные данные облака удалены с этого компьютера.",
  none: "Учётных данных облака на этом компьютере нет: удалять нечего. Без вашего согласия служба в облаке не регистрируется.",
  failed: "Не удалось удалить учётные данные облака. Попробуйте ещё раз позже.",
  unavailable: "Служба недоступна — удалить не удалось. Ничего не изменено.",
  foreign: "Связь со службой заблокирована (см. тревогу на главной) — удалить не удалось.",
};

function exportText(r: ExportReply): string {
  switch (r.state) {
    case "saved": {
      const skipped = r.unreadable > 0 ? ` Не удалось прочитать файлов истории: ${r.unreadable} — их в выгрузке нет.` : "";
      return `Готово: файл сохранён. Отчётов в выгрузке: ${r.reports}.${skipped}`;
    }
    case "cancelled":
      return "Сохранение отменено — файл не создан.";
    case "unavailable":
      return "Служба недоступна — выгрузить данные не удалось. Файл не создан.";
    case "foreign":
      return "Связь со службой заблокирована (см. тревогу на главной) — выгрузить данные не удалось.";
    case "failed":
      return "Не удалось записать файл. Выберите другую папку и попробуйте ещё раз.";
  }
}

type Step<R> = { kind: "idle" } | { kind: "confirm" } | { kind: "running" } | { kind: "done"; result: R };

/** Действие с подтверждением на экране: кнопка → что произойдёт → «Да» или «Отмена» → итог. */
function Confirmed<R>({
  button,
  label,
  confirm,
  running,
  children,
  run,
  text,
}: {
  button: string;
  label: string;
  confirm: string;
  running: string;
  children: ReactNode;
  run: () => Promise<R>;
  text: (r: R) => string;
}) {
  const [step, setStep] = useState<Step<R>>({ kind: "idle" });
  return (
    <>
      {step.kind === "confirm" ? (
        <div role="group" aria-label={label}>
          {children}
          <p>
            <button
              type="button"
              className="primary"
              onClick={() => {
                setStep({ kind: "running" });
                void run().then((result) => setStep({ kind: "done", result }));
              }}
            >
              {confirm}
            </button>{" "}
            <button type="button" onClick={() => setStep({ kind: "idle" })}>
              Отмена
            </button>
          </p>
        </div>
      ) : (
        <p>
          <button type="button" disabled={step.kind === "running"} onClick={() => setStep({ kind: "confirm" })}>
            {button}
          </button>
        </p>
      )}
      {(step.kind === "running" || step.kind === "done") && (
        <p role="status" aria-live="polite">
          {step.kind === "running" ? running : text(step.result)}
        </p>
      )}
    </>
  );
}

export function Privacy({
  save = exportData,
  forget = forgetDevice,
  cloud = cloudStatus,
}: {
  save?: () => Promise<ExportReply>;
  forget?: () => Promise<ForgetReply>;
  cloud?: () => Promise<CloudState>;
}) {
  const [state, setState] = useState<CloudState | null>(null);
  const refresh = useCallback(() => cloud().then(setState), [cloud]);
  useEffect(() => void refresh(), [refresh]);
  useEffect(() => {
    if (state !== "revoke_pending") return;
    const timer = setInterval(() => void refresh(), PENDING_POLL_MS);
    return () => clearInterval(timer);
  }, [state, refresh]);
  const now = state ? CLOUD[state] : CLOUD_LOADING;
  const nothing = state === "off" || state === "no_consent";
  return (
    <section aria-labelledby="privacy-h">
      <h1 id="privacy-h">Приватность</h1>
      <p>Какие данные Guardian хранит на этом компьютере, что может уйти с него и как их выгрузить или удалить.</p>

      <section aria-labelledby="sent-h">
        <h2 id="sent-h">Что уходит с устройства сейчас</h2>
        <ul className="rows">
          <li>
            <span>
              <Icon name={nothing ? "check-circle" : "info"} size={20} /> Передаётся в облако
            </span>
            <strong className={nothing ? "state-checked" : "state-list_only"} role="status">
              {now.sent}
            </strong>
          </li>
          <li>
            <label htmlFor="cloud-analytics">
              <Icon name="lock" size={20} /> Облачная аналитика
            </label>
            <span>
              <input id="cloud-analytics" type="checkbox" role="switch" checked={state === "on"} disabled readOnly aria-describedby="cloud-note" />{" "}
              {now.analytics}
            </span>
          </li>
        </ul>
        <p id="cloud-note" role="note">
          {now.note}
        </p>
      </section>

      <section aria-labelledby="catalog-h">
        <h2 id="catalog-h">Какие данные собираются</h2>
        {GROUPS.map((g) => (
          <div key={g.leaves}>
            <h3>{g.title}</h3>
            <p role="note">{g.note}</p>
            <ul>
              {titles(g.leaves).map((t) => (
                <li key={t}>{t}</li>
              ))}
            </ul>
          </div>
        ))}
        <h3>Не собирается никогда</h3>
        <ul>
          {inventory.not_collected.map((t) => (
            <li key={t}>{t}</li>
          ))}
        </ul>
      </section>

      <section aria-labelledby="export-h">
        <h2 id="export-h">Выгрузить данные</h2>
        <p>
          В файл JSON попадут история проверок за последние 90 дней, последние записи журнала действий и настройки.
          Файл сохраняется туда, куда вы укажете.
        </p>
        <Confirmed
          button="Выгрузить данные…"
          label="Подтверждение выгрузки"
          confirm="Выбрать файл и сохранить"
          running="Собираем историю и сохраняем файл…"
          run={save}
          text={exportText}
        >
          <p>
            <Icon name="warning" size={20} /> <strong>Внимание:</strong> история проверок — по сути карта слабых мест
            этого компьютера. В папке, которую вы выберете, файл смогут прочитать ваши программы. Не отправляйте его
            посторонним. Паролей, cookies и содержимого ваших файлов в нём нет — Guardian их не собирает.
          </p>
        </Confirmed>
      </section>

      <section aria-labelledby="forget-h">
        <h2 id="forget-h">Удалить устройство из облака</h2>
        <p>
          Снимает согласие на облако, удаляет с этого компьютера учётные данные для него, если они есть, и просит
          облако их отозвать. Снова устройство зарегистрируется, только если вы дадите новое согласие. В облаке о нём хранится только хеш токена, а не сам токен, и одноразовые значения против повтора запросов.
          Хеш удаляется не позже чем через 1 час 15 минут, одноразовые значения — не позже чем через 17 минут.
        </p>
        {state === "revoke_pending" && (
          <p role="status">
            <Icon name="warning" size={20} /> <strong>Отзыв в облаке ещё не выполнен.</strong> Служба повторит запрос,
            когда облако будет доступно. Если этого не случится, учётные данные перестанут действовать сами — не позже
            чем через час после удаления.
          </p>
        )}
        <Confirmed
          button="Удалить устройство из облака…"
          label="Подтверждение удаления"
          confirm="Удалить"
          running="Удаляем…"
          run={async () => {
            const reply = await forget();
            void refresh();
            return reply;
          }}
          text={(r) => FORGET_TEXT[r]}
        >
          <p>
            Учётные данные облака будут удалены с этого компьютера, согласие на облако — снято. История проверок, журнал и настройки останутся.
          </p>
        </Confirmed>
      </section>
    </section>
  );
}
