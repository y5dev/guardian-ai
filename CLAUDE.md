@AGENTS.md

## Claude Code

- Проектные настройки — `.claude/settings.json`: deny-список секретов и опасных команд + хук
  `.claude/hooks/sensitive-guard.js` (PreToolUse на Read/Edit/Write/Bash/PowerShell/Grep/Glob). Правишь хук —
  добавь кейс в `.claude/hooks/sensitive-guard.test.js` и прогони `bash init.sh`.
- Команды цикла — `/loop:queue-add`, `/loop:queue-status`, `/loop:run-task <N>`, `/loop:review-pr <N>`.
- Личные локальные правила — `CLAUDE.local.md` (в `.gitignore`); он не должен ослаблять правила из `AGENTS.md`.
