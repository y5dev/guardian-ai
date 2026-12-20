fn main() {
    // `guardian-agent service` — запуск диспетчером служб Windows (так прописан в ImagePath); иначе — версия.
    #[cfg(windows)]
    if std::env::args().nth(1).as_deref() == Some("service") {
        if let Err(e) = guardian_agent::service::run() {
            eprintln!("service dispatcher: {e}");
            std::process::exit(1);
        }
        return;
    }
    println!("{} {}", guardian_agent::name(), env!("CARGO_PKG_VERSION"));
}
