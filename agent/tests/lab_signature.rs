//! Лаборатория S2 (docs/TEST_LAB.md): вердикт проверки подписи для файла, который выбрал проверяющий, — под монитором
//! сети. Только чтение. Обычный прогон тест пропускает.
#![cfg(windows)]

#[test]
#[ignore = "лаборатория S2: файл задаёт переменная GUARDIAN_SIG_FILE"]
fn inspect_file_from_env() {
    let path = std::env::var_os("GUARDIAN_SIG_FILE").expect("GUARDIAN_SIG_FILE");
    let t = guardian_agent::signature::inspect(path.as_ref(), &mut Default::default());
    println!(
        "hash={:?} signature={:?} revocation={:?} catalog={}",
        t.hash, t.signature, t.revocation, t.catalog_signed
    );
    if let Ok(want) = std::env::var("GUARDIAN_SIG_EXPECT") {
        assert_eq!(format!("{:?}", t.signature), want, "GUARDIAN_SIG_EXPECT");
    }
}
