import test from 'node:test';
import assert from 'node:assert/strict';
import { scanText, formatText, formatJson, mask } from '../src/core.js';

test('detects GitHub PAT in added diff line', () => {
  const r = scanText('+++ b/app.js\n+const token = "github_pat_' + 'a'.repeat(30) + '";');
  assert.equal(r.counts.high, 1);
  assert.equal(r.findings[0].id, 'GITHUB_PAT');
});
test('detects sensitive filenames', () => {
  const r = scanText('+++ b/.env\n+SECRET=1');
  assert.equal(r.findings.some(f => f.id === 'SENSITIVE_FILE'), true);
});
test('masks secret previews', () => {
  assert.doesNotMatch(mask('sk-proj-abcdefghijklmnopqrstuvwx'), /abcdefgh/);
});
test('respects maxLines', () => {
  const r = scanText('line\n'.repeat(50), { maxLines: 10 });
  assert.equal(r.scannedLines, 10);
});
test('formats JSON and text reports', () => {
  const r = scanText('+console.log(1)');
  assert.equal(JSON.parse(formatJson(r)).findings[0].id, 'DEBUG_PRINT');
  assert.match(formatText(r), /Scanned/);
});
