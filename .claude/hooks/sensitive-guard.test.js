// .claude/hooks/sensitive-guard.test.js
const assert = require('node:assert');
const { test } = require('node:test');
const { execFileSync } = require('node:child_process');
const path = require('node:path');

const HOOK = path.join(__dirname, 'sensitive-guard.js');

function run(input) {
  const out = execFileSync('node', [HOOK], { input: JSON.stringify(input), encoding: 'utf8' });
  return out.trim() ? JSON.parse(out) : null;
}
const decision = (r) => r && r.hookSpecificOutput && r.hookSpecificOutput.permissionDecision;

test('blocks git push origin main', () => {
  const r = run({ tool_name: 'Bash', tool_input: { command: 'git push origin main' } });
  assert.strictEqual(decision(r), 'deny');
});

test('blocks git push to master via HEAD ref', () => {
  const r = run({ tool_name: 'Bash', tool_input: { command: 'git push origin HEAD:master' } });
  assert.strictEqual(decision(r), 'deny');
});

test('allows git push origin feature/x', () => {
  const r = run({ tool_name: 'Bash', tool_input: { command: 'git push origin feature/billing' } });
  assert.strictEqual(r, null);
});

test('blocks git push --all origin', () => {
  const r = run({ tool_name: 'Bash', tool_input: { command: 'git push --all origin' } });
  assert.strictEqual(decision(r), 'deny');
});

test('blocks git push --mirror origin', () => {
  const r = run({ tool_name: 'Bash', tool_input: { command: 'git push --mirror origin' } });
  assert.strictEqual(decision(r), 'deny');
});

test('blocks git -c key=val push origin main', () => {
  const r = run({ tool_name: 'Bash', tool_input: { command: 'git -c http.x=y push origin main' } });
  assert.strictEqual(decision(r), 'deny');
});

test('allows git push origin feature/main-menu (no false positive)', () => {
  const r = run({ tool_name: 'Bash', tool_input: { command: 'git push origin feature/main-menu' } });
  assert.strictEqual(r, null);
});

// --- Покрытие инструмента PowerShell (раньше — дыра: matcher был только Bash) ---

test('blocks git push origin main via PowerShell tool', () => {
  const r = run({ tool_name: 'PowerShell', tool_input: { command: 'git push origin main' } });
  assert.strictEqual(decision(r), 'deny');
});

test('blocks reading .env via PowerShell Get-Content', () => {
  const r = run({ tool_name: 'PowerShell', tool_input: { command: 'Get-Content backend\\workers\\.env' } });
  assert.strictEqual(decision(r), 'deny');
});

test('allows harmless PowerShell command', () => {
  const r = run({ tool_name: 'PowerShell', tool_input: { command: 'Get-ChildItem src' } });
  assert.strictEqual(r, null);
});





// --- Grep/Glob (утечка секретов через поиск) ---

test('blocks Grep targeting .env files via glob', () => {
  const r = run({ tool_name: 'Grep', tool_input: { pattern: 'JWT', glob: '**/.env*' } });
  assert.strictEqual(decision(r), 'deny');
});

test('blocks Grep with path into secrets/', () => {
  const r = run({ tool_name: 'Grep', tool_input: { pattern: 'password', path: 'secrets/' } });
  assert.strictEqual(decision(r), 'deny');
});

test('allows Grep whose content-pattern mentions .env (no false positive)', () => {
  const r = run({ tool_name: 'Grep', tool_input: { pattern: '\\.env', path: 'backend/workers/src' } });
  assert.strictEqual(r, null);
});

test('blocks Glob pattern targeting .dev.vars', () => {
  const r = run({ tool_name: 'Glob', tool_input: { pattern: '**/.dev.vars' } });
  assert.strictEqual(decision(r), 'deny');
});

// --- Запись в doc/ ---

test('blocks Write into doc/', () => {
  const r = run({ tool_name: 'Write', tool_input: { file_path: 'doc/terms.md', content: 'x' } });
  assert.strictEqual(decision(r), 'deny');
});

test('allows Read of non-secret doc/ file', () => {
  const r = run({ tool_name: 'Read', tool_input: { file_path: 'doc/ecomm-notes.md' } });
  assert.strictEqual(r, null);
});

test('allows Write into backend/workers/docs/ (docs != doc)', () => {
  const r = run({ tool_name: 'Write', tool_input: { file_path: 'backend/workers/docs/MAIB_AUDIT.md', content: 'x' } });
  assert.strictEqual(r, null);
});

test('PowerShell: message flags are checked whole (expressions evaluate inside args)', () => {
  const r = run({ tool_name: 'PowerShell', tool_input: { command: 'git commit -m (gc(".env"))' } });
  assert.strictEqual(decision(r), 'deny');
});

// --- Ложные блокировки .env в командах (сессии 15–16.12) ---

const bash = (command) => run({ tool_name: 'Bash', tool_input: { command } });

for (const command of [
  'sed -n 1,40p wrangler.toml.example .env.example',
  'diff .env.example .env.sample && cat .dev.vars.example',
  'git grep -n "process\\.env" -- src',
  'git -C backend/workers grep -n process\\.env',
  'grep -iE "^\\+.*(\\.env|info\\.txt)" /tmp/mr75.diff',
  'git diff origin/develop | grep -nE "\\.env|doc/info\\.txt|\\.dev\\.vars"',
  'rg -n -e "\\.dev\\.vars" -g "*.ts" src',
  'orca orchestration send --from x --type worker_done --subject "ok" --body "не трогал .env и doc/info.txt"',
  "node tools/claim.mjs release T-0083; orca orchestration send --from x --body 'хук ловил .dev.vars в тексте'",
  'glab mr create --title "fix" --description "убрали чтение .env из скрипта"',
  'git commit -m "docs: .env.local больше не нужен"',
]) {
  test(`allows: ${command}`, () => assert.strictEqual(bash(command), null));
}

for (const command of [
  'cat .env',
  'cat backend/workers/.env.local',
  'cp .dev.vars x',
  "sed -i 's/a/b/' .env.local",
  'grep -n SECRET .env',
  'grep -n "process\\.env" .env.production',
  'rg -n KEY -g ".env*"',
  'echo x > .dev.vars',
  'orca orchestration send --from x --body "$(cat .env)"',
  'git commit -m "x" && cat .env',
  'grep "$(cat .dev.vars)" src/index.ts',
  'bash -c "grep x .env"',
  // обходы из security-ревью
  'grep \\" .env \\"',
  'grep -f .env src/index.ts',
  'grep -vf .env src/index.ts',
  'cp -m .env /tmp/x',
  'install --title .dev.vars /tmp/x',
  'git checkout -m .env',
  'grep "<(cp .env /tmp/x)" src',
  "grep <.env ''",
  "grep -e <.env ''",
  'git commit -m >.env',
  'git commit -m "x; cat .env',
  'Get-Content "backend\\workers\\.env"',
]) {
  test(`blocks: ${command}`, () => assert.strictEqual(decision(bash(command)), 'deny'));
}

// --- ложные блокировки: dry-run, heredoc/-m, *.example ---
const sh = (command) => decision(run({ tool_name: 'Bash', tool_input: { command } }));

test('allows commit message heredoc mentioning git push origin main', () => {
  const cmd = "git commit -F - <<'EOF'\ndocs: git push origin main запрещён\nEOF";
  assert.strictEqual(sh(cmd), null);
});

test('allows git commit -m mentioning git push origin main', () => {
  assert.strictEqual(sh("git commit -m 'docs: git push origin main запрещён'"), null);
});

test('blocks real deploy chained after a heredoc commit', () => {
  const cmd = "git commit -F - <<'EOF'\nmsg\nEOF\ngit push origin main";
  assert.strictEqual(sh(cmd), 'deny');
});

test('still checks heredoc body when fed to an interpreter', () => {
  assert.strictEqual(sh("bash <<'EOF'\ngit push origin main\nEOF"), 'deny');
});

test('allows reading .env.example and .env.test.example', () => {
  for (const p of ['.env.example', 'frontend/app/.env.test.example', '.dev.vars.example']) {
    assert.strictEqual(decision(run({ tool_name: 'Read', tool_input: { file_path: p } })), null, p);
  }
  assert.strictEqual(sh('cat .env.test.example'), null);
});

test('still blocks .env, .env.local, .dev.vars, .env.example.bak', () => {
  for (const p of ['.env', '.env.local', 'app/.env.production', '.dev.vars', '.env.example.bak']) {
    assert.strictEqual(decision(run({ tool_name: 'Read', tool_input: { file_path: p } })), 'deny', p);
  }
});

test('does not strip unquoted heredoc (command substitution runs)', () => {
  assert.strictEqual(sh('git commit -F - <<EOF\n$(git push origin main)\nEOF'), 'deny');
});

test('does not strip heredoc piped into an interpreter', () => {
  assert.strictEqual(sh("cat <<'EOF' | bash\ngit push origin main\nEOF"), 'deny');
});

test('heredoc body is checked unless a text consumer reads it (cat > file, variable here-string)', () => {
  assert.strictEqual(sh("cat <<'EOF' > /tmp/x.sh\ngit push origin main\nEOF"), 'deny');
  const ps = (command) => decision(run({ tool_name: 'PowerShell', tool_input: { command } }));
  assert.strictEqual(ps("$s = @'\ngit push origin main\n'@\niex $s"), 'deny');
  assert.strictEqual(ps("git commit -m @'\ngit push origin main\n'@"), null);
});

for (const [tool, command] of [
  ['Bash', 'git push --force-with-lease origin Y/feature-x'],
  ['PowerShell', 'git push --force-with-lease origin Y/feature-x'],
  ['PowerShell', "orca orchestration send --from x --body 'git push origin main после мержа' --subject 'push в main'"],
  ['PowerShell', 'orca orchestration send --from x --body "push main ok"'],
]) {
  test(`allows: ${tool} ${command}`, () => assert.strictEqual(run({ tool_name: tool, tool_input: { command } }), null));
}

for (const [tool, command] of [
  ['Bash', 'git push --force origin Y/feature-x'],
  ['Bash', 'git push -f origin Y/feature-x'],
  ['Bash', 'git push --force-with-lease origin develop'],
  ['Bash', 'git push origin +develop'],
  ['Bash', 'git push --force-with-lease origin main'],
  ['PowerShell', "orca orchestration send --from x --body 'ok'; git push origin main"],
  ['PowerShell', 'orca orchestration send --from x --body "$(git push origin main )"'],
]) {
  test(`blocks: ${tool} ${command}`, () => assert.strictEqual(decision(run({ tool_name: tool, tool_input: { command } })), 'deny'));
}

test('heredoc after a separator on a git commit line is still checked', () => {
  assert.strictEqual(sh("git commit -m x; bash <<'EOF'\ngit push origin main\nEOF"), 'deny');
  assert.strictEqual(sh("git log | node <<'EOF'\ngit push origin main\nEOF"), 'deny');
});

// --- Guardian AI ---
const verdict = (tool, tool_input) => decision(run({ tool_name: tool, tool_input }));
test('allows gh pr create --base main (develop пока нет)', () => {
  assert.strictEqual(verdict('Bash', { command: 'gh pr create --base main --title x --body-file b.md' }), null);
});
test('blocks signing keys and secrets/', () => {
  for (const f of ['.ENV', 'App/.Env.Local', 'SECRETS/x', 'certs/codesign.PFX', 'certs/codesign.pfx', 'key.pem', 'build/app.snk', 'secrets/token.txt'])
    assert.strictEqual(verdict('Read', { file_path: f }), 'deny', f);
});
test('allows Read of doc/ (стратегия читается), blocks Write into doc/', () => {
  assert.strictEqual(run({ tool_name: 'Read', tool_input: { file_path: 'doc/strategy.md' } }), null);
  assert.strictEqual(verdict('Write', { file_path: 'doc/x.md', content: 'x' }), 'deny');
  assert.strictEqual(verdict('Write', { file_path: 'Doc/x.md', content: 'x' }), 'deny');
});
for (const command of ['git add -f doc/', 'git add --force doc/plan.md', 'git add -Af doc', 'gh pr merge 3 --squash --admin']) {
  test(`blocks: ${command}`, () => assert.strictEqual(verdict('Bash', { command }), 'deny'));
}
test('allows git add docs/ and plain git add', () => {
  assert.strictEqual(verdict('Bash', { command: 'git add -f docs/FACTORY.md' }), null);
  assert.strictEqual(verdict('Bash', { command: 'git add AGENTS.md' }), null);
});

// --- Ложные блокировки 19.12 (из bash-audit.log): текст '…' с < >, проза в node -e, PowerShell-сообщения ---
const nodeTickets =
  "cd tasks/queue && node -e '\nconst fs=require(\"fs\");\nconst tail=`\n- Запрещено: чтение .env*/.dev.vars, секреты в репо.\n`;\n" +
  'for (const f of fs.readdirSync(".")) fs.writeFileSync(f, fs.readFileSync(f, "utf8") + tail);\n\'';
for (const [tool, command] of [
  ['Bash', 'gh pr view 6 --json mergeable,mergeStateStatus,statusCheckRollup'],
  ['PowerShell', 'gh pr view 6 --json mergeable,mergeStateStatus --jq ".mergeable"'],
  ['Bash', "gh pr view 6 --json mergeable --jq .mergeable; orca orchestration send --from x --body 'образ <200 МБ, шаблон env.example вместо .env.example, .env на сервер'"],
  ['Bash', "node -e \"const fs=require('fs');console.log(fs.readdirSync('tasks/queue'))\""],
  ['Bash', nodeTickets],
  ['PowerShell', "node -e 'const fs=require(\"fs\");console.log(\"нельзя читать .env и backup/\", fs.readdirSync(\"tasks/queue\"))'"],
  ['PowerShell', "gh pr create --base develop --title 'fix: .env.example' --body 'хук ловил .env и backup/ в тексте'"],
  ['PowerShell', "git commit -m 'docs: не читаем .dev.vars'"],
  ['Bash', 'git push --force-with-lease origin y5dev/t-0016-x'],
  ['PowerShell', 'git push --force-with-lease -u origin y5dev/t-0016-x'],
]) {
  test(`allows: ${tool} ${command.slice(0, 80)}`, () => assert.strictEqual(run({ tool_name: tool, tool_input: { command } }), null));
}

test('allows writing .env.example', () => {
  assert.strictEqual(run({ tool_name: 'Write', tool_input: { file_path: 'deploy/ru/.env.example', content: 'X=' } }), null);
});

for (const [tool, command] of [
  ['Bash', 'cat .env'],
  ['Bash', 'cat backend/api/.dev.vars'],
  ['Bash', 'ls secrets/'],
  ['Bash', 'git push --force origin x'],
  ['Bash', 'git push --force-with-lease origin main'],
  ['Bash', "node -e \"console.log(require('fs').readFileSync('.env','utf8'))\""],
  ['Bash', "node -e 'require(\"fs\").readFileSync(\"backend/api/.dev.vars\")'"],
  ['Bash', "node -e \"require('child_process').execSync('cat .env')\""],
  ['Bash', "python -c \"import os; os.system('cat .env')\""],
  ['Bash', "gh pr comment 1 --body \"$(cat .env)\""],
  ['Bash', "gh pr comment 1 --body 'x' && cat .env"],
  ['PowerShell', "node -e 'require(\"fs\").readFileSync(\".env\")'"],
  ['PowerShell', 'gh pr comment 1 --body (Get-Content .env -Raw)'],
  ['PowerShell', "gh pr comment 1 --body 'ok'; Get-Content .env"],
  ['PowerShell', 'git push --force origin x'],
  ['PowerShell', 'git push --force-with-lease origin develop'],
  // обходы из security-ревью PR #27
  ['Bash', "gh pr comment 1 --body \"a'$(cat .env)'b\""],
  ['Bash', "node -e \"x='$(cat .env)'\""],
  ['Bash', "node -e \"x='`cat .dev.vars`'\""],
  ['PowerShell', "gh pr comment 1 --body 'x\u2019; Get-Content .env; \u2018y'"],
  ['PowerShell', "node -e 'x\u2019; Get-Content .env; \u2018y'"],
  ['Bash', "gh pr comment 1 --body $'\\''$(cat${IFS}.env)''"],
  ['PowerShell', "git commit -m @'\nmsg\n\u2019@\nGet-Content .env\n'@"],
  ['Bash', "gh pr comment 1 --body $'\\''' --body ';cat .env;echo \\'"],
  ['Bash', "git commit -m @'\nx'; cat .env; echo '\n'@"],
]) {
  test(`blocks: ${tool} ${command.slice(0, 80)}`, () => assert.strictEqual(decision(run({ tool_name: tool, tool_input: { command } })), 'deny'));
}

// --- T-0060: слияние PR через API в обход `gh pr merge` (УГ-16) ---
for (const tool of ['Bash', 'PowerShell']) {
  for (const command of [
    'gh api -X PUT repos/y5dev/guardian-ai/pulls/5/merge',
    'gh api -XPUT repos/o/r/pulls/5/merge',
    'gh api -X put /repos/o/r/pulls/5/merge',
    'gh api -iX PUT repos/o/r/pulls/5/merge',
    'curl -sX PUT https://api.github.com/repos/o/r/pulls/5/merge',
    'curl -T body.json https://api.github.com/repos/o/r/pulls/5/merge',
    'curl --json @b.json https://api.github.com/repos/o/r/pulls/5/merge',
    'gh api -X PUT \\\n  repos/o/r/pulls/5/merge',
    'gh api -f "merge_method=squash\nx=y" repos/o/r/pulls/5/merge',
    "gh api graphql -f query='mutation{enablePullRequestAutoMerge(input:{pullRequestId:\"PR_x\"}){clientMutationId}}'",
    "gh api graphql -f query='mutation{mergeBranch(input:{repositoryId:\"R\",base:\"develop\",head:\"x\"}){clientMutationId}}'",
    'gh api repos/o/r/merges -f base=develop -f head=x',
    'gh api -X PATCH repos/o/r/git/refs/heads/develop -f sha=abc -F force=true',
    'gh api repos/o/r/git/refs -f ref=refs/heads/main -f sha=abc',
    'gh api -vX PUT repos/o/r/pulls/5/merge',
    'gh api -X PUT repos/o/r/pulls/5/%6derge',
    'gh api -X PUT repos/o/r/contents/a.txt -f message=x -f content=eA== -f branch=develop',
    'gh api -X POST repos/o/r/git/commits -f message=x',
    'curl https://api.github.com/repos/o/r/pulls/5/merge',
    "gh api graphql -f query='mutation{createCommitOnBranch(input:{}){clientMutationId}}'",
    'gh api graphql -F query=@q.graphql',
    'gh api --method PUT repos/o/r/pulls/5/merge',
    'gh api --method=PUT repos/o/r/pulls/5/merge -f merge_method=squash',
    'gh api repos/o/r/pulls/5/merge --method put',
    'gh api repos/{owner}/{repo}/pulls/5/merge -X POST',
    'gh api -X "$M" repos/o/r/pulls/5/merge',
    'gh api repos/o/r/pulls/5/merge -f merge_method=squash',
    'gh api repos/o/r/pulls/5/merge -F sha=abc',
    'gh api repos/o/r/pulls/5/merge --raw-field merge_method=merge',
    'gh api repos/o/r/pulls/5/merge --input body.json',
    'gh.exe api -X PUT "repos/o/r/pulls/5/merge"',
    'git status && gh api -X PUT repos/o/r/pulls/5/merge',
    'curl -X PUT -H "Authorization: token x" https://api.github.com/repos/o/r/pulls/5/merge',
    "gh api graphql -f query='mutation{mergePullRequest(input:{pullRequestId:\"PR_x\"}){clientMutationId}}'",
  ]) {
    test(`blocks merge via API: ${tool} ${command.slice(0, 70)}`, () => assert.strictEqual(verdict(tool, { command }), 'deny'));
  }
}
for (const command of [
  'Invoke-RestMethod -Method Put -Uri https://api.github.com/repos/o/r/pulls/5/merge',
  'Invoke-RestMethod -Uri "https://api.github.com/repos/o/r/pulls/5/merge" -Method:PUT',
  "Invoke-WebRequest -Me 'Put' https://api.github.com/repos/o/r/pulls/5/merge",
  'gh api -X PUT `\n  repos/o/r/pulls/5/merge',
  'Invoke-RestMethod -Uri https://api.github.com/repos/o/r/pulls/5/merge -InFile b.json -Method Put',
]) {
  test(`blocks merge via API: PowerShell ${command.slice(0, 70)}`, () => assert.strictEqual(verdict('PowerShell', { command }), 'deny'));
}
// Чтение через gh api — без ложных срабатываний.
for (const tool of ['Bash', 'PowerShell']) {
  for (const command of [
    'gh api repos/y5dev/guardian-ai/pulls/5/merge',
    'gh api -X GET repos/o/r/pulls/5/merge',
    'gh api --method=get repos/o/r/pulls/5/merge -i',
    'gh api repos/o/r/pulls/5 --jq .merged',
    'gh api repos/o/r/pulls/5/reviews --jq ".[] | {user: .user.login, author_association, state}"',
    "gh api repos/o/r/issues/5/comments --paginate --jq '.[] | select(.author_association==\"OWNER\") | .body'",
    'gh api repos/o/r/issues/5 --jq .id',
    'gh api repos/o/r/git/refs/heads/develop --jq .object.sha',
    'gh api repos/o/r/contents/README.md --jq .sha',
    'gh api "repos/o/r/pulls/5/merge" -H "Accept: application/vnd.github+json" --include',
    "gh api graphql -f query='{node(id:\"PVTIF_x\"){id}}'",
    'gh pr view 5 --json mergeable,mergedAt',
    'gh pr checks 5 --watch',
    "gh pr comment 5 --body 'не делать gh api -X PUT repos/o/r/pulls/5/merge'",
  ]) {
    test(`allows read: ${tool} ${command.slice(0, 70)}`, () => assert.strictEqual(verdict(tool, { command }), null));
  }
}
test('blocks GraphQL mutation in heredoc of gh api (heredoc у gh api не снимается)', () => {
  const command = "gh api graphql --input - <<'EOF'\n{\"query\":\"mutation{mergePullRequest(input:{}){clientMutationId}}\"}\nEOF";
  assert.strictEqual(verdict('Bash', { command }), 'deny');
});
for (const [tool, command] of [
  ['Bash', 'gh api repositories/1/pulls/5/merge -X PUT'],
  ['Bash', "gh api repos/o/r/pulls/5/me''rge -X PUT"],
  ['Bash', 'gh api repos/o/r/pulls/5/merge ""-XPUT'],
  ['Bash', 'gh api repos/o/r/pulls/5/merge \\-XPUT'],
  ['PowerShell', 'gh api repos/o/r/pulls/5/merge `-XPUT'],
  ['Bash', 'F=-XPUT; gh api $F repos/o/r/pulls/5/merge'],
  ['PowerShell', 'gh api @a repos/o/r/pulls/5/merge'],
  ['Bash', 'cat flags.txt | xargs gh api repos/o/r/pulls/5/merge'],
  ['Bash', "gh api graphql -F query='@q.graphql'"],
  ['Bash', 'gh api graphql -f query="$Q"'],
  ['PowerShell', 'gh api graphql -f "query=$q"'],
  ['Bash', "gh api graphql -f query='mutation{addProjectV2ItemById(input:{}){item{id}}}'"],
  ['Bash', "gh api graphql -f query='mutation{merge'\"PullRequest\"'(input:{}){clientMutationId}}'"],
]) {
  test(`blocks API merge obfuscation: ${tool} ${command.slice(0, 70)}`, () => assert.strictEqual(verdict(tool, { command }), 'deny'));
}
// Пятое ревью: brace-раскрытие, подстановки внутри слова, merge-upstream, endpoint из переменной, --input.
for (const [tool, command] of [
  ['Bash', 'gh api {-X,PUT} repos/o/r/pulls/5/merge'],
  ['Bash', 'gh api repos/o/r/pulls/5/merge -X{,}PUT'],
  ['Bash', 'gh api repos/o/r/merge-upstream -f branch=develop'],
  ['Bash', 'gh api -X POST repos/o/r/merge-upstream'],
  ['Bash', 'gh api repos/o/r/pulls/5/merge -X GE*'],
  ['Bash', 'gh api graphql -f query="mu`echo t`ation{x}"'],
  ['Bash', 'gh api graphql -f query="mu${x}tation{x}"'],
  ['PowerShell', 'gh api graphql -f query=(Get-Content q.graphql -Raw)'],
  ['Bash', 'gh api "$E" -F query=x'],
  ['Bash', "gh api $(echo graphql) -f query='{x}'"],
  ['Bash', 'gh api repos/o/r/issues/5/comments --input c.json'],
  ['Bash', "gh api repos/o/r/issues/5/comments -f body='mutation'"],
]) {
  test(`blocks API bypass (review 5): ${tool} ${command.slice(0, 70)}`, () => assert.strictEqual(verdict(tool, { command }), 'deny'));
}
for (const [tool, command] of [
  ['Bash', 'gh api repos/{owner}/{repo}/pulls/5/merge'],
  ['Bash', 'gh api repos/y5dev/guardian-ai/issues/5 --jq .id'],
  ['Bash', 'gh api repos/y5dev/guardian-ai/issues/2/sub_issues -X POST -F sub_issue_id=123'],
  ['PowerShell', 'gh api repos/y5dev/guardian-ai/issues/7/dependencies/blocked_by -X POST -F issue_id=456'],
  ['Bash', "gh api graphql -f query='{node(id:\"PVTIF_x\"){... on ProjectV2IterationField{configuration{iterations{id title startDate}}}}}'"],
]) {
  test(`allows (review 5): ${tool} ${command.slice(0, 70)}`, () => assert.strictEqual(verdict(tool, { command }), null));
}
// Шестое ревью: endpoint после флага без значения, glob, brace-последовательности.
for (const [tool, command] of [
  ['Bash', 'gh api -i $E -f query=x'],
  ['Bash', "gh api graph?l -f query='{viewer{login}}'"],
  ['Bash', 'gh api graph* -F query=x'],
  ['Bash', 'gh api graphql -f query=mu{t..t}ation{x}'],
  ['Bash', 'gh api repos/o/r/pulls/5/merg{e..e} -X PUT'],
  ['Bash', 'gh api repos/o/r/pulls/5/merg? -X PUT'],
  ['PowerShell', 'gh api graphql -f query=$q'],
  ['Bash', "curl -d '{\"query\":\"{viewer{login}}\"}' https://api.github.com/graphql"],
]) {
  test(`blocks API bypass (review 6): ${tool} ${command.slice(0, 70)}`, () => assert.strictEqual(verdict(tool, { command }), 'deny'));
}
for (const [tool, command] of [
  ['Bash', "gh api graphql -f query='{viewer{login}}' --jq '.data.viewer.login'"],
  ['PowerShell', "gh api graphql -f query='{viewer{login}}' --jq '.data.viewer.login'"],
  ['PowerShell', 'Select-String -Path docs/*.md -Pattern graphql'],
]) {
  test(`allows (review 6): ${tool} ${command.slice(0, 70)}`, () => assert.strictEqual(verdict(tool, { command }), null));
}
// Седьмое ревью: {branch} подставляет имя ветки; curl/irm с телом к GitHub или на адрес из переменной.
for (const [tool, command] of [
  ['Bash', 'gh api -X PUT repos/{owner}/{repo}/pulls/{branch}'],
  ['Bash', 'gh api -X PUT repos/o/r/pulls/5/{repo}'],
  ['Bash', 'curl -d @body.json https://api.github.com/graph$x'],
  ['Bash', 'curl -X POST -d @b.json "$URL"'],
  ['PowerShell', 'Invoke-RestMethod -Method Post -InFile b.json -Uri https://api.github.com/x'],
  ['PowerShell', 'irm $u -Body $b -Method Post'],
]) {
  test(`blocks API bypass (review 7): ${tool} ${command.slice(0, 70)}`, () => assert.strictEqual(verdict(tool, { command }), 'deny'));
}
for (const [tool, command] of [
  ['Bash', 'gh api repos/{owner}/{repo}/pulls/5/merge'],
  ['Bash', 'curl -s https://api.github.com/repos/o/r/pulls/5'],
  ['Bash', 'curl -d x=1 http://localhost:8080/health'],
]) {
  test(`allows (review 7): ${tool} ${command.slice(0, 70)}`, () => assert.strictEqual(verdict(tool, { command }), null));
}
// Ревью безопасности PR #76: токен владельца — админ репо. Запись через gh api — только allowlist путей.
for (const tool of ['Bash', 'PowerShell']) {
  for (const command of [
    'gh api -X DELETE repos/y5dev/guardian-ai/branches/develop/protection',
    'gh api -X PUT repos/y5dev/guardian-ai/branches/main/protection --input p.json',
    'gh api -X DELETE repos/y5dev/guardian-ai/rulesets/123',
    'gh api repos/y5dev/guardian-ai/rulesets -f name=x -f enforcement=disabled',
    'gh api repos/y5dev/guardian-ai/keys -f title=k -f key=ssh-ed25519AAAA -F read_only=false',
    'gh api -X PUT repos/y5dev/guardian-ai/collaborators/stranger -f permission=admin',
    'gh api -X PATCH repos/y5dev/guardian-ai -F private=false',
    'gh api --method PATCH repos/{owner}/{repo} -f default_branch=x',
    'gh api -X PUT repos/y5dev/guardian-ai/actions/permissions -F enabled=false',
    'gh api repos/y5dev/guardian-ai/hooks -f name=web -f config[url]=https://x',
    'gh api -X PUT repos/y5dev/guardian-ai/actions/secrets/TOKEN -f encrypted_value=x',
    'gh api -X DELETE repos/y5dev/guardian-ai/issues/5/comments',
    'gh api -X POST repos/other/repo/issues/5/comments -f body=x',
    'gh api repos/y5dev/guardian-ai/issues/5/comments/../../../branches/main/protection -X DELETE',
    'gh api --help repos/y5dev/guardian-ai/keys',
    'gh repo edit --visibility public --accept-visibility-change-consequences',
    'gh repo deploy-key add key.pub --allow-write',
    'gh repo deploy-key delete 1',
    'gh secret set TOKEN --body x',
    'gh secret delete TOKEN',
    'gh variable set X --body y',
    'gh variable delete X',
    'gh repo delete y5dev/guardian-ai --yes',
    'gh repo sync y5dev/guardian-ai --branch develop',
    'gh repo set-default other/repo',
    "gh alias set m 'api -X PUT repos/o/r/pulls/5/merge'",
    "sh -c 'gh api -X DELETE repos/y5dev/guardian-ai/rulesets/1'",
    // T-0074: вне GH_ALLOW (раньше разрешались как чтение); чтение репо — через gh api.
    'gh repo view y5dev/guardian-ai --json name',
    'gh secret list',
  ]) {
    test(`blocks repo settings write:${tool} ${command.slice(0, 70)}`, () => assert.strictEqual(verdict(tool, { command }), 'deny'));
  }
  for (const command of [
    "gh api repos/y5dev/guardian-ai/issues/5/comments -f body='Security review: OK'",
    "gh api -X POST repos/y5dev/guardian-ai/issues/5/labels -f 'labels[]=P0'",
    'gh api -X DELETE repos/y5dev/guardian-ai/issues/5/labels/P0',
    'gh api -X POST repos/y5dev/guardian-ai/issues/2/sub_issues -F sub_issue_id=123',
    'gh api --method POST /repos/y5dev/guardian-ai/issues/7/dependencies/blocked_by -F issue_id=456',
    'gh api -X POST repos/{owner}/{repo}/issues/7/comments -f body=x',
    'gh api repos/y5dev/guardian-ai/branches/develop/protection',
    "gh api repos/y5dev/guardian-ai/rulesets --jq '.[].name'",
    "gh api repos/y5dev/guardian-ai/collaborators --jq '.[].login'",
    'gh api -X GET search/issues -f q=repo:y5dev/guardian-ai',
  ]) {
    test(`allows allowlisted gh api write / read: ${tool} ${command.slice(0, 70)}`, () => assert.strictEqual(verdict(tool, { command }), null));
  }
}
// Восьмое ревью: экранированное имя программы, PowerShell --% и \, gh variable remove, лишний/нет путь.
for (const [tool, command] of [
  ['Bash', 'g\\h api -X DELETE repos/y5dev/guardian-ai/rulesets/1'],
  ['Bash', '"gh" api -X DELETE repos/y5dev/guardian-ai/rulesets/1'],
  ['PowerShell', 'gh --% api -X DELETE repos/y5dev/guardian-ai/rulesets/1'],
  ['PowerShell', 'gh api repos/y5dev/guardian-ai/issues/5/comments -f "a=\\" repos/o/r -X PATCH "'],
  ['Bash', 'gh variable remove X'],
  ['PowerShell', 'gh variable remove X'],
  ['Bash', 'gh api repos/y5dev/guardian-ai/issues/5/comments repos/o/r -f body=x'],
  ['Bash', 'gh api -f body=x'],
]) {
  test(`blocks gh api parse bypass (review 8): ${tool} ${command.slice(0, 70)}`, () => assert.strictEqual(verdict(tool, { command }), 'deny'));
}
// Аккаунт владельца: ключи, токен, расширения gh. gh auth status — разрешён.
for (const tool of ['Bash', 'PowerShell']) {
  for (const command of [
    'gh ssh-key add k.pub --title x',
    'gh ssh-key delete 1 --yes',
    'gh gpg-key add k.asc',
    'gh gpg-key delete ABC --yes',
    'gh auth token',
    'gh auth refresh -s admin:org',
    'gh auth login --with-token',
    'gh auth logout',
    'gh auth setup-git',
    'gh extension install owner/gh-x',
    'gh extension exec x',
    'gh extension upgrade --all',
    'gh extension remove x',
    'gh release create v1.0.0 app.msi',
    'gh release upload v1.0.0 app.msi --clobber',
    'gh release edit v1.0.0 --draft=false',
    'gh release delete v1.0.0 --yes',
    'gh workflow run ci.yml --ref develop',
    'gh workflow enable ci.yml',
    'gh api -X PUT repos/y5dev/guardian-ai/issues/5/labels -f labels[]=x',
    'gh api -X DELETE repos/y5dev/guardian-ai/issues/5/labels',
    'gh api -X POST repos/y5dev/guardian-ai/issues/5/labels/P0',
    'gh secret --repo y5dev/guardian-ai set TOKEN --body x',
    'gh secret -R y5dev/guardian-ai delete TOKEN',
    'gh repo --verbose edit --visibility public',
    'gh auth --hostname github.com token',
    'gh ext install owner/gh-x',
    'gh extensions exec x',
    'gh auth status -t',
    'gh auth status --show-token',
    'gh auth status --hostname github.com -t',
    'echo "$(gh api -X DELETE repos/y5dev/guardian-ai/rulesets/1)"',
    'gh secret --body "a b" set TOKEN',
    'gh secret --repo "y5dev/guardian-ai" --app "actions x" set TOKEN',
    'gh auth -t status',
    'gh auth --show-token=true status',
    'gh auth -ht github.com status',
    'true;gh secret set TOKEN',
    'true&&gh release create v1',
    '{ gh workflow run ci.yml; }',
    "sh -c 'gh secret --repo o/r set X'",
    "sh -c 'gh auth status --show-token'",
    'gh workflow disable ci.yml',
    'gh run cancel 123',
    'gh run delete 123',
  ]) {
    test(`blocks gh account command: ${tool} ${command}`, () => assert.strictEqual(verdict(tool, { command }), 'deny'));
  }
  for (const command of ['gh auth status', 'gh workflow list', 'gh workflow view ci.yml', 'gh auth status --hostname github.com', 'gh run rerun 123 --failed', 'gh run view 123 --log-failed', 'gh run list --branch t-1', 'gh run watch 123', 'gh pr edit 5 --body-file pr.md', 'gh issue comment 5 --body-file c.md', 'gh project item-add 3 --owner y5dev --url https://github.com/y5dev/guardian-ai/issues/5', 'gh --version', 'gh pr list; echo secret set', 'gh auth status --active', 'gh auth status -h github.com', 'gh auth status --hostname=github.com','echo "$(gh pr list)"','git config --get credential.helper']) {
    test(`allows gh read command: ${tool} ${command}`, () => assert.strictEqual(verdict(tool, { command }), null));
  }
  // T-0074: allowlist подкоманд gh — всё, чего нет в GH_ALLOW, запрещено, в том числе чтение, которое циклу не нужно.
  for (const command of [
    'gh extension list',
    'gh ext list',
    'gh ssh-key list',
    'gh release list',
    'gh release view v1.0.0',
    'gh secret list --repo y5dev/guardian-ai',
    'gh secret list; echo set',
    'gh label create x',
    'gh issue delete 5 --yes',
    'gh repo delete y5dev/guardian-ai --yes',
    'gh pr merge 5',
    'gh pr merge 5 --squash --delete-branch',
    'gh pr review 5 --approve',
    'gh codespace create',
    'gh xyz',
    'gh help secret',
    // Флаги перед группой подкоманд.
    'gh -R o/r secret set X',
    'gh --repo o/r workflow run x',
    'gh -R y5dev/guardian-ai pr merge 5',
    'gh --repo=o/r secret set X',
    // Токен и учётные данные.
    'gh auth git-credential get',
    'gh auth -h github.com git-credential get',
    'git credential fill',
    'printf "protocol=https\\nhost=github.com\\n" | git credential fill',
    'git -c credential.helper= credential fill',
    'git credential-manager get',
    'git-credential-manager get',
    'git "credential" fill',
    // Авто-ревью 3019669: имя программы, которое раскроет shell; git credential через алиас; аргументы auth status.
    'gh${IFS}secret${IFS}set X',
    '{gh,secret,set} X',
    'gh$x secret set X',
    "git -c alias.x='!git credential fill' x",
    'git -c alias.c=credential c fill',
    "git -c alias.x='!gh secret set X' x",
    'git config alias.c credential',
    'git config --global credential.helper store',
    'cat ~/.git-credentials',
    'cat ~/.config/gh/hosts.yml',
    'cat ~/.git-cred*',
    'cat ~/.config/git/credentials',
    'cat ~/.config/gh/h*',
    'ls ~/.config/gh',
    'cat "$APPDATA/GitHub CLI/"*',
    'gh auth status -at',
    'gh auth status -ta',
    'gh auth status --hostname=github.com --show-token',
    'gh auth status -h github.com -t',
    'gh auth status --show-token=1',
    // Обёртки.
    "sh -c 'gh -R o/r secret set X'",
    "bash -c 'git credential fill'",
    'xargs gh secret set X',
  ]) {
    test(`blocks gh outside allowlist: ${tool} ${command}`, () => assert.strictEqual(verdict(tool, { command }), 'deny'));
  }
}
// Перенос строки внутри команды не разрывает проверку: \ + перевод строки (Bash), ` + перевод строки (PowerShell).
for (const [tool, command] of [
  ['Bash', 'gh secret \\\nset X'],
  ['Bash', 'gh -R o/r \\\nsecret set X'],
  ['Bash', 'gh pr \\\nmerge 5'],
  ['Bash', 'git credential \\\nfill'],
  ['Bash', 'git push origin \\\nmain'],
  ['Bash', 'gh auth status \\\n--show-token'],
  ['Bash', "$'\\x67h' secret set X"],
  ['Bash', "$'\\147h' secret set X"],
  ['PowerShell', 'Get-Content "$env:APPDATA/GitHub CLI/hosts.yml"'],
  ['PowerShell', 'gh secret `\nset X'],
  ['PowerShell', 'gh secret `\r\nset X'],
  ['PowerShell', 'gh -R o/r `\nsecret set X'],
  ['PowerShell', 'gh pr `\nmerge 5'],
  ['PowerShell', 'git credential `\nfill'],
  ['PowerShell', 'git push origin `\nmain'],
  ['PowerShell', 'gh auth status `\n-t'],
]) {
  test(`blocks command split by line continuation: ${tool} ${JSON.stringify(command)}`, () =>
    assert.strictEqual(verdict(tool, { command }), 'deny'));
}
for (const [tool, command] of [
  ['Bash', 'gh pr view 5 \\\n  --repo y5dev/guardian-ai'],
  ['PowerShell', 'gh pr view 5 `\n  --repo y5dev/guardian-ai'],
]) {
  test(`allows allowlisted gh split by line continuation: ${tool}`, () => assert.strictEqual(verdict(tool, { command }), null));
}
// Каждая команда gh из AGENTS.md и .claude/commands/loop/ проходит хук; упоминания запретов — блокируются.
{
  const fs = require('node:fs');
  const root = path.join(__dirname, '..', '..');
  const docs = ['AGENTS.md', ...fs.readdirSync(path.join(root, '.claude/commands/loop')).map((f) => `.claude/commands/loop/${f}`)];
  // Упоминания в тексте правил: что запрещено. Хук обязан их блокировать.
  const DOC_DENIED = new Set([
    'gh pr merge',
    'gh pr merge --admin',
    'gh api',
    'gh secret',
    'gh ssh-key',
    'gh auth token',
    'gh auth status --show-token',
    'gh extension install',
    'gh release create',
    'gh workflow run',
  ]);
  // «gh api …/pulls/<n>/merge» — упоминание PUT-слияния без метода; как написано (GET) это чтение статуса.
  // «gh <группа> <действие> [аргументы]» — шаблон формы, не команда.
  const DOC_PROSE = new Set(['gh api …/pulls/<n>/merge', 'gh <группа> <действие> [аргументы]']);
  const fill = (c) =>
    c
      .replace(/<n>|\bN\b|\{n\}/g, '5')
      .replace(/\{epic\}/g, '2')
      .replace(/\bITEM\b/g, 'PVTI_x')
      .replace(/<ID>/g, '52616a91')
      .replace(/<основная ветка>/g, 'develop')
      .replace(/<файл>/g, 'body.md')
      .replace(/<область>/g, 'infra');
  const cmds = new Set();
  for (const f of docs) {
    const text = fs.readFileSync(path.join(root, f), 'utf8');
    for (const m of text.matchAll(/`(gh [^`]+)`/g)) cmds.add(m[1].replace(/\s*\n\s*/g, ' '));
    for (const m of text.matchAll(/^[ \t]*(gh [^\n]+)$/gm)) cmds.add(m[1].trim());
  }
  test('docs mention every DOC_DENIED entry (list stays current)', () => {
    for (const c of DOC_DENIED) assert.ok(cmds.has(c), `нет в документации: ${c}`);
  });
  for (const c of cmds) {
    if (DOC_PROSE.has(c)) continue;
    const want = DOC_DENIED.has(c) ? 'deny' : null;
    for (const tool of ['Bash', 'PowerShell']) {
      test(`docs gh command ${want ? 'blocked' : 'allowed'}: ${tool} ${c.slice(0, 80)}`, () =>
        assert.strictEqual(verdict(tool, { command: fill(c) }), want));
    }
  }
}
// Fail-closed по каждому вхождению gh … api и регистр имени программы (Windows).
for (const [tool, command] of [
  ['Bash', "gh api repos/y5dev/guardian-ai/issues/5 --jq .id; sh -c 'gh api -X DELETE repos/y5dev/guardian-ai/rulesets/1'"],
  ['PowerShell', "gh api repos/y5dev/guardian-ai/issues/5 --jq .id; pwsh -c 'gh api -X DELETE repos/y5dev/guardian-ai/rulesets/1'"],
  ['Bash', 'GH api -X DELETE repos/y5dev/guardian-ai/rulesets/1'],
  ['PowerShell', 'Gh.exe api -X DELETE repos/y5dev/guardian-ai/rulesets/1'],
  ['PowerShell', 'GH API -X DELETE repos/y5dev/guardian-ai/rulesets/1'],
  ['PowerShell', 'GH repo edit --visibility public'],
  ['PowerShell', 'Gh.exe auth token'],
]) {
  test(`blocks gh api hidden/case variant: ${tool} ${command.slice(0, 70)}`, () => assert.strictEqual(verdict(tool, { command }), 'deny'));
}
test('allows two parsed gh api reads in one command', () => {
  const command = 'gh api repos/y5dev/guardian-ai/issues/5 --jq .id && gh api repos/y5dev/guardian-ai/issues/6 --jq .id';
  assert.strictEqual(verdict('Bash', { command }), null);
  assert.strictEqual(verdict('PowerShell', { command }), null);
});
test('allows full path to gh.exe for allowlisted write', () => {
  const command = '"C:/Program Files/GitHub CLI/gh.exe" api repos/y5dev/guardian-ai/issues/5/comments -f body=x';
  assert.strictEqual(verdict('Bash', { command }), null);
});
test('blocks gh api with a variable in the path (path invisible to the hook)', () => {
  assert.strictEqual(verdict('Bash', { command: 'gh api repos/y5dev/guardian-ai/issues/$n --jq .id' }), 'deny');
});
test('allows paths with /Git/ outside the API', () => {
  assert.strictEqual(verdict('Bash', { command: 'ls "C:/Program Files/Git/usr/bin"' }), null);
});
test('allows reading local .git/refs (не API)', () => {
  assert.strictEqual(verdict('Bash', { command: 'cat .git/refs/heads/main' }), null);
  assert.strictEqual(verdict('PowerShell', { command: 'Get-Content .git/refs/heads/main' }), null);
});
test('allows searching for mergePullRequest (no graphql call)', () => {
  assert.strictEqual(verdict('PowerShell', { command: 'Select-String -Path .claude/hooks/*.js -Pattern mergePullRequest' }), null);
  assert.strictEqual(verdict('Bash', { command: 'grep -rn mergePullRequest .claude/' }), null);
});
test('blocks GraphQL mergePullRequest via curl', () => {
  const command = 'curl -d \'{"query":"mutation{mergePullRequest(input:{pullRequestId:\\"x\\"}){clientMutationId}}"}\' https://api.github.com/graphql';
  assert.strictEqual(verdict('Bash', { command }), 'deny');
});
