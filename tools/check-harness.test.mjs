import assert from 'node:assert';
import { test } from 'node:test';
import { checkFeatures, checkRepo, checkRunners } from './check-harness.mjs';

const f = (o) => ({ id: 'F1', title: 't', behavior: 'b', status: 'not_started', verification: ['x'], ...o });

test('valid feature list passes', () => {
  assert.deepStrictEqual(checkFeatures({ features: [f(), f({ id: 'F2', depends_on: ['F1'] })] }), []);
});

test('rejects passing without evidence, two in_progress, broken depends_on', () => {
  assert.strictEqual(checkFeatures({ features: [f({ status: 'passing' })] }).length, 1);
  assert.strictEqual(checkFeatures({ features: [f({ status: 'in_progress' }), f({ id: 'F2', status: 'in_progress' })] }).length, 1);
  assert.strictEqual(checkFeatures({ features: [f({ depends_on: ['F9'] })] }).length, 1);
});

test('repo: doc/ must be ignored and untracked, secrets untracked', () => {
  assert.deepStrictEqual(checkRepo('doc/\r\n', ['README.md', '.env.example', 'docs/x.md']), []);
  assert.strictEqual(checkRepo('node_modules/\n', []).length, 1);
  assert.strictEqual(checkRepo('doc/\n', ['doc/plan.md', '.env', 'app/.env.local', 'certs/sign.pfx', 'secrets/k', 'api/.dev.vars', 'Doc/x', 'KEY.PEM']).length, 8);
});

test('workflows: runs-on только стандартные бесплатные раннеры GitHub', () => {
  assert.deepStrictEqual(checkRunners([['ci.yml', 'jobs:\n  a:\n    runs-on: ubuntu-latest\n  b:\n    runs-on: windows-latest \n    # runs-on: [self-hosted, linux]\n']]), []);
  assert.strictEqual(checkRunners([['ci.yml', '  a:\n    runs-on: [self-hosted, linux, x64, guardian]\n  b:\n    runs-on: ubuntu-latest-4-cores\n  c:\n    runs-on: ${{ matrix.os }}\n  d:\n    runs-on: [ubuntu-latest]\n']]).length, 4);
});
