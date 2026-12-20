import type { ServiceView } from "./service";

// Недоверенные строки (имена программ, текст модели) выводятся только как текст JSX — без вставки HTML.
export function Dashboard({ service }: { service: ServiceView }) {
  return (
    <section>
      <h1>Dashboard</h1>
      <p>Состояние защиты появится здесь. Заглушка.</p>
      <p role={service.alarm ? "alert" : undefined} className={service.alarm ? "alarm" : undefined}>
        Служба: {service.text}
      </p>
    </section>
  );
}

export function Report() {
  return (
    <section>
      <h1>Отчёт</h1>
      <p>Отчёт о состоянии системы появится здесь. Заглушка.</p>
    </section>
  );
}

export function Settings() {
  return (
    <section>
      <h1>Настройки</h1>
      <p>Настройки появятся здесь. Заглушка.</p>
    </section>
  );
}
