import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createAssert, finish, PKG } from './commons.mjs';

function questionsExe() {
  const fromEnv = process.env.PM_COMMONS_QUESTIONS_TEST;
  if (fromEnv && existsSync(fromEnv)) return resolve(fromEnv);
  const name = process.platform === 'win32'
    ? 'pm-commons-questions-test.exe'
    : 'pm-commons-questions-test';
  for (const dir of ['dev', 'release']) {
    const candidate = join(PKG, 'build', dir, name);
    if (existsSync(candidate)) return candidate;
  }
  return join(PKG, 'build', 'dev', name);
}

const checks = createAssert();
const { assert } = checks;
const exe = questionsExe();
if (!existsSync(exe)) {
  console.error(`pm-commons-questions-test not built: ${exe}`);
  process.exit(1);
}
console.log(`pm-commons-questions-test  ${exe}`);
const r = spawnSync(exe, [], { cwd: PKG, encoding: 'utf8', timeout: 30_000 });
const out = String(r.stdout || '').trim();
const err = String(r.stderr || '').trim();
assert(r.status === 0, `questions Q1-Q6 (${out || err || `exit ${r.status}`})`);
finish(checks);
