#!/usr/bin/env node
import { readFileSync, existsSync, statSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { scanText, formatText, formatJson } from './src/core.js';

const args = process.argv.slice(2);
if (args.includes('--help') || args.includes('-h')) {
  console.log('commit-guard — scan diffs or files for secrets and hygiene issues\n\nUsage: node cli.js <path|-> [--json] [--strict] [--max-lines N]');
  process.exit(0);
}
const json = args.includes('--json'), strict = args.includes('--strict');
const ml = args.indexOf('--max-lines'), maxLines = ml >= 0 ? Number(args[ml + 1]) : 10000;
const target = args.find(a => !a.startsWith('-') && a !== String(maxLines)) || '-';
function walk(p) {
  if (statSync(p).isFile()) return [p];
  const out = [];
  for (const e of readdirSync(p, { withFileTypes: true })) {
    if (['node_modules', '.git'].includes(e.name)) continue;
    const f = join(p, e.name);
    if (e.isDirectory()) out.push(...walk(f)); else if (e.isFile()) out.push(f);
  }
  return out;
}
let input = '';
if (target === '-') input = readFileSync(0, 'utf8');
else if (!existsSync(target)) { console.error('Not found: ' + target); process.exit(2); }
else input = walk(target).map(f => '+++ b/' + f + '\n' + readFileSync(f, 'utf8')).join('\n');
const report = scanText(input, { maxLines });
console.log(json ? formatJson(report) : formatText(report));
process.exit(strict && report.counts.high > 0 ? 1 : 0);
