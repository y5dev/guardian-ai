import { Component, type ReactNode } from "react";
import { Icon } from "./icons";

type Props = { children: ReactNode; reload?: () => void };

/**
 * Граница ошибок вокруг App (T-0229): исключение при отрисовке не должно оставлять пустое окно.
 * Текст фиксированный — ни исключения, ни стека, ни данных отчёта на экране.
 */
export class CrashBoundary extends Component<Props, { crashed: boolean }> {
  state = { crashed: false };

  static getDerivedStateFromError() {
    return { crashed: true };
  }

  render() {
    if (!this.state.crashed) return this.props.children;
    const reload = this.props.reload ?? (() => window.location.reload());
    return (
      <main>
        <h1>Guardian AI</h1>
        <div className="plaque alarm" role="alert">
          <Icon name="warning" />
          <div>
            <p>Окно не смогло показать данные. Состояние защиты неизвестно.</p>
            <p>Состояние защиты можно посмотреть без Guardian: откройте «Безопасность Windows».</p>
            <button type="button" onClick={reload}>
              Открыть заново
            </button>
          </div>
        </div>
      </main>
    );
  }
}
