fn main() {
    // Первая строка: DLL по имени — только из System32 (ADR 0003, «Требования к PR 3»; и для службы тоже).
    #[cfg(windows)]
    guardian_agent::update::restrict_dll_search();
    // Системные каталоги — по данным Windows, а не по переменным среды: их задают раздел службы или запустивший `update`.
    #[cfg(windows)]
    guardian_agent::update::restore_system_env();
    // `guardian-agent update` — проверка и запуск установки обновления (окно UAC; параметров больше нет).
    #[cfg(windows)]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("update")) {
        std::process::exit(guardian_agent::update::main());
    }
    // `guardian-agent parse-threat-data kev|nvd` — разбор скачанного файла (T-0155): stdin → stdout. Служба запускает его
    // в AppContainer без сети и доступа к файлам (`threat_sandbox`).
    if std::env::args().nth(1).as_deref() == Some(guardian_agent::threat_parse::ARG) {
        std::process::exit(guardian_agent::threat_parse::main());
    }
    // `guardian-agent service` — запуск диспетчером служб Windows (так прописан в ImagePath); иначе — версия.
    #[cfg(windows)]
    if std::env::args().nth(1).as_deref() == Some("service") {
        if let Err(e) = guardian_agent::service::run() {
            eprintln!("service dispatcher: {e}");
            std::process::exit(1);
        }
        return;
    }
    // Метка лабораторной сборки (docs/TEST_LAB.md, S5): installer/build.ps1 сверяет её со своим ключом -Lab.
    let lab = if guardian_agent::release_pins::LAB {
        "-lab"
    } else {
        ""
    };
    println!(
        "{} {}{lab}",
        guardian_agent::name(),
        env!("CARGO_PKG_VERSION")
    );
}
