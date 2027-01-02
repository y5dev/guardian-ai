import { useEffect, useState, type ReactNode } from "react";
import inventory from "../../../docs/data-inventory.json";
import { Icon } from "./icons";
import { exportData, forgetDevice, threatData, type ExportReply, type ForgetReply } from "./service";

// Экран «Приватность» (T-0044). Перечень данных строится по каталогу docs/data-inventory.json (тот же, что проверяет
// CI), а не по отдельному списку. Облачная часть не подключена (решение владельца): ничего не отправляется.
// Статистика использования не собирается (ADR 0006), переключателя для неё нет. Экспорт и удаление — только после подтверждения на экране.

type Leaves = "on_consent" | "credential_to_cloud" | "revocation_on_consent" | "download_on_consent" | "never";
const GROUPS: { leaves: Leaves; title: string; note: string }[] = [
  {
    leaves: "on_consent",
    title: "Может уйти только с вашего согласия",
    note: "Только обезличенно и только с вашего согласия, например для ИИ-объяснения находок. Сейчас ничего не отправляется.",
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
  {
    leaves: "download_on_consent",
    title: "Загружается с вашего согласия",
    note: "Открытые списки уязвимостей с сайтов CISA и NVD и обновления Guardian с GitHub — у каждого своё согласие в окне Windows; сайты источников видят IP-адрес, время и имя программы в запросе файлов (GuardianAI). Список ваших программ и версия Guardian не отправляются. Обновления сейчас не запрашиваются: в этой сборке ещё нет ключей для их проверки.",
  },
  { leaves: "never", title: "Не покидает этот компьютер", note: "Хранится только здесь." },
];

const titles = (l: Leaves) => inventory.entries.filter((e) => e.leaves_device === l).map((e) => e.title);

/** Дано ли согласие на загрузку списков уязвимостей — со слов службы; меняется в «Настройках». */
function DownloadConsent() {
  const [on, setOn] = useState<boolean | null>();
  useEffect(() => {
    void threatData().then(setOn);
  }, []);
  return (
    <p role="status">
      {on === undefined
        ? "Узнаём состояние…"
        : on === null
          ? "Служба недоступна — разрешена ли загрузка списков уязвимостей, неизвестно."
          : on
            ? "Сейчас загрузка списков уязвимостей разрешена. Запретить можно в разделе «Настройки»."
            : "Сейчас загрузка списков уязвимостей выключена: запросов нет. Разрешить можно в разделе «Настройки»."}
    </p>
  );
}

const FORGET_TEXT: Record<ForgetReply, string> = {
  forgotten: "Готово: учётные данные облака удалены с этого компьютера.",
  none: "Учётных данных облака на этом компьютере нет: устройство в облаке не регистрировалось. Удалять нечего.",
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
export function Confirmed<R>({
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
}: {
  save?: () => Promise<ExportReply>;
  forget?: () => Promise<ForgetReply>;
}) {
  return (
    <section aria-labelledby="privacy-h">
      <h1 id="privacy-h">Приватность</h1>
      <p>Какие данные Guardian хранит на этом компьютере, что может уйти с него и как их выгрузить или удалить.</p>

      <section aria-labelledby="sent-h">
        <h2 id="sent-h">Что уходит с устройства сейчас</h2>
        <ul className="rows">
          <li>
            <span>
              <Icon name="check-circle" size={20} /> Передаётся в облако
            </span>
            <strong className="state-checked" role="status">
              ничего
            </strong>
          </li>
          <li>
            <span>
              <Icon name="lock" size={20} /> Статистика использования
            </span>
            <span>не собирается</span>
          </li>
        </ul>
        <p role="note">
          Guardian не собирает статистику использования. Облачная часть не подключена, данные не покидают устройство. Проверка, оценка и рекомендации работают на этом
          компьютере без облака.
        </p>
      </section>

      <section aria-labelledby="catalog-h">
        <h2 id="catalog-h">Какие данные собираются</h2>
        {GROUPS.map((g) => (
          <div key={g.leaves}>
            <h3>{g.title}</h3>
            <p role="note">{g.note}</p>
            {g.leaves === "download_on_consent" && <DownloadConsent />}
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
          Удаляет с этого компьютера учётные данные для облака, если они есть. Пока облачная часть не подключена,
          устройство к облаку не обращается; сетевой отзыв и запрет повторной регистрации появятся до её включения.
          В облаке о нём хранится только хеш токена, а не сам токен, и одноразовые значения против повтора запросов.
          Хеш удаляется не позже чем через 1 час 15 минут, одноразовые значения — не позже чем через 17 минут.
        </p>
        <Confirmed
          button="Удалить устройство из облака…"
          label="Подтверждение удаления"
          confirm="Удалить"
          running="Удаляем…"
          run={forget}
          text={(r) => FORGET_TEXT[r]}
        >
          <p>
            Учётные данные облака будут удалены с этого компьютера. История проверок, журнал и настройки останутся.
          </p>
        </Confirmed>
      </section>
    </section>
  );
}
