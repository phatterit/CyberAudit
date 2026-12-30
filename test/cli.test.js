import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import path from 'node:path';
import { startFixture } from './helpers/fixture-server.js';

const execFileAsync = promisify(execFile);
const CLI = path.resolve('bin/cyberaudit.js');

async function runCli(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI, ...args]);
    return { code: 0, stdout, stderr };
  } catch (err) {
    return { code: err.code ?? 1, stdout: err.stdout || '', stderr: err.stderr || '' };
  }
}

test('CLI supports --help, --json, --fail-under and error exit codes', async () => {
  const help = await runCli(['--help']);
  assert.equal(help.code, 0);
  assert.match(help.stdout, /CyberAudit/);

  const badUrl = await runCli(['not-a-valid://url']);
  assert.equal(badUrl.code, 2);

  const fixture = await startFixture('bad');
  try {
    const jsonRes = await runCli(['--json', '--allow-private', fixture.url]);
    assert.equal(jsonRes.code, 0);
    const report = JSON.parse(jsonRes.stdout);
    assert.equal(report.tool.name, 'CyberAudit');
    assert.ok(Array.isArray(report.findings));

    const failUnder = await runCli(['--json', '--allow-private', '--fail-under', '101', fixture.url]);
    assert.equal(failUnder.code, 1);
  } finally {
    await fixture.close();
  }
});
