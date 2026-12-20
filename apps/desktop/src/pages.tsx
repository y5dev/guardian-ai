// Недоверенные строки (имена программ, текст модели) выводятся только как текст JSX — без вставки HTML.
export function Dashboard({ serviceStatus }: { serviceStatus: string }) {
  return (
    <section>
      <h1>Dashboard</h1>
      <p>Состояние защиты появится здесь. Заглушка.</p>
      <p>Служба: {serviceStatus}</p>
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
