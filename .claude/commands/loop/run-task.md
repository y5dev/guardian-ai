---
name: "Loop: Run Task"
description: Воркер — довести один issue до PR с зелёным CI
category: Autonomous Loop
argument-hint: <номер issue>
---

Довести один issue до PR, готового к ревью безопасности.

**Input**: номер issue `N`.

**Steps**
1. `gh issue view N --repo y5dev/guardian-ai --comments`. Есть незакрытые «blocked by» или issue противоречит
   `tasks/GOAL.md` — не брать, сообщить оркестратору.
2. Статус → **In progress** (AGENTS.md, «Задачи и статусы»). Если issue ссылается на фичу `F00X` — она становится
   `in_progress` в `feature_list.json` (не больше одной).
3. Ветка от свежей основной ветки (`develop`, если есть, иначе `main`), в своём worktree.
4. Тест до кода для логики; затем код. Скоуп — только этот issue.
5. `bash init.sh` — зелёный. Обновить `feature_list.json` (статус, `evidence`: дата, коммит, команда, результат).
6. PR по шаблону `.github/pull_request_template.md`: `gh pr create --base <основная ветка> --body-file <файл>`,
   в описании `Closes #N`. Статус → **In review**.
7. Ожидание CI — один `gh pr checks <n> --watch` в фоне. Красный — чинить в той же ветке.
8. Сообщить оркестратору: PR готов к `/loop:review-pr`.

**Guardrails**
- Не мержить, не пушить в `main`, не трогать `doc/` и секреты.
- Стоп-триггеры (CI красный 3 итерации, 2 блокирующих вердикта ревьюера, нужно запретное действие) →
  статус **Blocked** + комментарий в issue: ветка, причина, этап.
