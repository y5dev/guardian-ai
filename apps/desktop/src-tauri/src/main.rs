// Release: без консольного окна. Приложение работает от обычного пользователя (manifest asInvoker по умолчанию).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    guardian_desktop::run();
}
