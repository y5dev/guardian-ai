# docs — документация

[Страницы доверия](trust/README.md): конфиденциальность, перечень данных, обновление, удаление, инциденты.

Для пользователей: [руководство](user/GUIDE.md), [частые вопросы](user/FAQ.md), [поддержка и диагностика](user/SUPPORT.md).

[VISION](VISION.md) — зачем продукт, [PRD](PRD.md) — что входит в MVP, [ARCHITECTURE](ARCHITECTURE.md) — три части и
границы доверия, [adr/](adr/) — архитектурные решения (стек десктопа — ADR 0001, стек облака — ADR 0002,
[подписанные обновления](adr/0003-signed-updates.md) — ADR 0003, предложено,
[регистрация устройств и токены](adr/0004-device-auth.md) — ADR 0004,
[статус доступа: хранение и сроки ключей](adr/0005-access-status-storage.md) — ADR 0005,
[приватная аналитика](adr/0006-private-analytics.md) — ADR 0006, предложено),
[DATA_INVENTORY](DATA_INVENTORY.md) — какие данные собираются, где хранятся и что может уйти с устройства.

Безопасность: [модель угроз](THREAT_MODEL.md), [пакет для внешнего аудитора](AUDIT.md), [политика безопасности](../SECURITY.md).

Зависимости: [разбор оповещений, SHA действий и чек-лист релиза](DEPENDENCIES.md).

Риск-движок: [RISK_ENGINE](RISK_ENGINE.md). Источники данных об уязвимостях и их лицензии: [THREAT_SOURCES](THREAT_SOURCES.md).

Тестирование: [политика безопасных тестов](TEST_POLICY.md), [тестовая лаборатория](TEST_LAB.md) и [угрозы и тесты](SECURITY_TESTS.md). Замер ресурсов службы — [PERF_BASELINE](PERF_BASELINE.md).
