// УГ-18: главное окно создаётся с запретом внешней навигации и новых окон. Саму `is_local` проверяет tests/nav.rs,
// здесь — что lib.rs её подключает. По тексту, без линковки tauri (на Windows тестовый exe с tauri требует manifest).
use std::path::Path;

const NAVIGATION: &str =
    ".on_navigation(|url|{nav::is_local(url.scheme(),url.host_str(),cfg!(debug_assertions))})";
const NEW_WINDOW: &str = ".on_new_window(|_,_|NewWindowResponse::Deny)";

/// Код без строчных комментариев и пробелов: закомментированный вызов вызовом не считается.
fn compact(src: &str) -> String {
    src.lines()
        .map(|l| l.split("//").next().unwrap())
        .flat_map(|l| l.chars())
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// Окно одно, и в его цепочке — ровно по одному нужному обработчику (второй вызов заменил бы первый).
fn check(src: &str) -> Result<(), String> {
    let code = compact(src);
    if code.contains("/*") {
        return Err("блочный комментарий: проверка его не разбирает".into());
    }
    if code.matches("WindowBuilder::").count() != 1 || code.contains("WebviewBuilder") {
        return Err("окно создаётся не в одном месте".into());
    }
    let chain = code
        .split_once("WebviewWindowBuilder::new(app,\"main\",WebviewUrl::default())")
        .and_then(|(_, rest)| rest.split_once(".build()"))
        .ok_or("главное окно не найдено")?
        .0;
    for (call, want) in [
        (".on_navigation(", NAVIGATION),
        (".on_new_window(", NEW_WINDOW),
    ] {
        if chain.matches(call).count() != 1 || !chain.contains(want) {
            return Err(want.into());
        }
    }
    Ok(())
}

/// Весь код десктопа: окно, созданное в другом файле, тоже попадает под проверку.
fn sources() -> String {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = String::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        assert!(p.is_file(), "подкаталог src/ проверка не читает: {p:?}");
        out += &std::fs::read_to_string(p).unwrap();
        out.push('\n');
    }
    out
}

#[test]
fn main_window_blocks_navigation_and_new_windows() {
    check(&sources()).unwrap();
}

#[test]
fn window_without_handlers_fails() {
    let ok = r#"WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
        .on_navigation(|url| {
            nav::is_local(url.scheme(), url.host_str(), cfg!(debug_assertions))
        })
        .on_new_window(|_, _| NewWindowResponse::Deny)
        .build()?;"#;
    check(ok).unwrap();
    let nav_call = "nav::is_local(url.scheme(), url.host_str(), cfg!(debug_assertions))";
    for (what, bad) in [
        (
            "нет on_navigation",
            ok.replace(".on_navigation(", ".other("),
        ),
        (
            "нет on_new_window",
            ok.replace(".on_new_window(", ".other("),
        ),
        (
            "on_new_window в комментарии",
            ok.replace(".on_new_window(", "// .on_new_window("),
        ),
        ("навигация разрешена всегда", ok.replace(nav_call, "true")),
        (
            "отладочный режим в релизе",
            ok.replace("cfg!(debug_assertions)", "true"),
        ),
        ("новые окна разрешены", ok.replace("::Deny", "::Allow")),
        (
            "второй обработчик отменяет первый",
            ok.replace(".build()", ".on_navigation(|_| true).build()"),
        ),
        ("второе окно", format!("{ok}\n{ok}")),
        ("окна нет", String::new()),
    ] {
        assert!(check(&bad).is_err(), "{what}");
    }
}

const RUN: &str =
    "#[cfg(windows)]pubfnrun(){startup::start(guardian_ipc::elevation::current(),refuse,open);}";

/// УГ-21: приложение собирается только в `open`, а `open` на Windows вызывает только `startup::start`.
fn check_start(lib: &str, main: &str) -> Result<(), String> {
    let code = compact(lib);
    if !compact(main).ends_with("fnmain(){guardian_desktop::run();}") {
        return Err("main делает не только run()".into());
    }
    if code.matches(RUN).count() != 1 || code.matches("pubfn").count() != 2 {
        return Err("run() начинается не с проверки прав".into());
    }
    let (before, open) = code.split_once("fnopen(){").ok_or("нет open()")?;
    if before.contains("tauri::Builder") || open.matches("tauri::Builder").count() != 1 {
        return Err("Tauri запускается не в open()".into());
    }
    let other = code
        .replace(RUN, "")
        .replace("#[cfg(not(windows))]pubfnrun(){open();}", "");
    if other.matches("open()").count() != 1 || other.contains("open,") {
        return Err("open() вызывается в обход проверки".into());
    }
    let refuse = before.split_once("fnrefuse(").ok_or("нет refuse()")?.1;
    if refuse.contains("guardian_ipc") || refuse.contains("WindowBuilder") {
        return Err("отказ не только показывает сообщение".into());
    }
    if !refuse.contains(".show();std::process::exit(1);}") {
        return Err("отказ не завершает процесс с ненулевым кодом".into());
    }
    Ok(())
}

#[test]
fn rights_are_checked_before_window_and_service() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let lib = std::fs::read_to_string(src.join("lib.rs")).unwrap();
    let main = std::fs::read_to_string(src.join("main.rs")).unwrap();
    check_start(&lib, &main).unwrap();
    let gate = "startup::start(guardian_ipc::elevation::current(), refuse, open);";
    for (what, bad) in [
        ("проверки нет", lib.replace(gate, "open();")),
        (
            "окно до проверки",
            lib.replace(gate, &format!("open(); {gate}")),
        ),
        (
            "служба до проверки",
            lib.replace(gate, &format!("link_code(); {gate}")),
        ),
        (
            "проверка в комментарии",
            lib.replace(gate, &format!("// {gate}")),
        ),
        (
            "служба при отказе",
            lib.replace(
                "    rfd::MessageDialog",
                "    guardian_ipc::pipe::rescan(); rfd::MessageDialog",
            ),
        ),
        (
            "код выхода 0",
            lib.replace("std::process::exit(1)", "std::process::exit(0)"),
        ),
        ("второй вход", format!("{lib}\npub fn run2() {{ open(); }}")),
    ] {
        assert_ne!(bad, lib, "{what}: замена не сработала");
        assert!(check_start(&bad, &main).is_err(), "{what}");
    }
    let early = main.replace(
        "guardian_desktop::run();",
        "other(); guardian_desktop::run();",
    );
    assert!(check_start(&lib, &early).is_err());
}

/// T-0196: выключить уведомления можно только через окно подтверждения ядра, и параметра «подтверждено» у команд нет.
fn check_confirm(src: &str) -> Result<(), String> {
    let code = compact(src);
    for (name, enabled) in [("notifications_off", "false"), ("notifications_on", "true")] {
        let want = format!(
            "#[tauri::command(async)]fn{name}(app:AppHandle,request:Request<'_>)->Answer{{change_notifications(&app,&request,{enabled})}}"
        );
        if !code.contains(&want) {
            return Err(format!("{name}: другие параметры или путь"));
        }
    }
    if code.matches("change_notifications(").count() != 3
        || code.matches("pipe::set_notifications(").count() != 1
        || code.matches("send()").count() != 2
    {
        return Err("к службе обращаются не из одного места".into());
    }
    // Категория разобрана, включение — сразу, выключение — только через окно.
    for want in [
        "ifenabled{returnsend();}",
        "answer::one_prompt(&OFF_PROMPT,answer::PROMPT_GAP,||{answer::turn_off(||confirm::ask(owner,category),send)})",
        "ifconfirm(){send()}else{only(\"cancelled\")}",
    ] {
        if code.matches(want).count() != 1 {
            return Err(want.into());
        }
    }
    Ok(())
}

#[test]
fn notifications_are_turned_off_only_after_the_core_dialog() {
    let src = sources();
    check_confirm(&src).unwrap();
    for (what, from, to) in [
        (
            "параметр «подтверждено»",
            "fn notifications_off(app: AppHandle, request: Request<'_>)",
            "fn notifications_off(app: AppHandle, request: Request<'_>, confirmed: bool)",
        ),
        ("без окна", "|| confirm::ask(owner, category)", "|| true"),
        (
            "выключение идёт путём включения",
            "change_notifications(&app, &request, false)",
            "change_notifications(&app, &request, true)",
        ),
        ("окно только для включения", "if enabled {", "if !enabled {"),
        (
            "отказ отправляет запрос",
            "if confirm() {",
            "if !confirm() {",
        ),
    ] {
        let bad = src.replace(from, to);
        assert_ne!(bad, src, "{what}: замена не сработала");
        assert!(check_confirm(&bad).is_err(), "{what}");
    }
}
