/* Commit Guard — zero-dependency diff & source hygiene engine */

const DETECTORS = [
  { id: 'GITHUB_PAT', severity: 'high', re: /github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9_]{20,}/g, label: 'GitHub token' },
  { id: 'OPENAI_KEY', severity: 'high', re: /sk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}/g, label: 'AI API key' },
  { id: 'AWS_KEY', severity: 'high', re: /AKIA[0-9A-Z]{16}/g, label: 'AWS access key' },
  { id: 'PRIVATE_KEY', severity: 'high', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, label: 'PEM private key' },
  { id: 'BEARER_TOKEN', severity: 'medium', re: /Bearer\s+[A-Za-z0-9._-]{24,}/g, label: 'Bearer token' },
  { id: 'JWT', severity: 'medium', re: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, label: 'JWT' },
  { id: 'DEBUG_PRINT', severity: 'low', re: /\bconsole\.log\s*\(|\bprint\s*\(/g, label: 'Debug print' },
  { id: 'WINDOWS_PATH', severity: 'low', re: /[A-Za-z]:\\[A-Za-z0-9_.\-]+|E:\/[A-Za-z0-9_.\-]+/g, label: 'Absolute Windows path' }
];
const SENSITIVE_FILE_RE = /(^|[\/])(?:\.env(?:\.[^/]+)?|id_rsa|id_ed25519|.*\.pem|.*\.key)$/i;

export function scanText(text, options = {}) {
  const maxLines = Number(options.maxLines) || 10000;
  const lines = String(text || '').split(/\r?\n/);
  const findings = [];
  let currentFile = '(input)';
  const push = (rule, lineNo, match) => findings.push({
    id: rule.id, severity: rule.severity, label: rule.label,
    file: currentFile, line: lineNo, preview: mask(String(match).slice(0, 60))
  });
  for (let i = 0; i < Math.min(lines.length, maxLines); i++) {
    const line = lines[i], lineNo = i + 1;
    const hdr = line.match(/^\+\+\+\s+b\/(.+)$/);
    if (hdr) { currentFile = hdr[1].trim(); continue; }
    if (/^diff --git /.test(line)) continue;
    const check = /^\+/.test(line) ? line.slice(1) : line;
    for (const rule of DETECTORS) {
      rule.re.lastIndex = 0;
      let m;
      while ((m = rule.re.exec(check)) !== null) {
        push(rule, lineNo, m[0]);
        if (m.index === rule.re.lastIndex) rule.re.lastIndex++;
      }
    }
    if (SENSITIVE_FILE_RE.test(currentFile) && /^\+/.test(line) && /^\+\+\+/.test(line) === false) {
      findings.push({ id: 'SENSITIVE_FILE', severity: 'high', label: 'Sensitive file added', file: currentFile, line: lineNo, preview: mask(line.slice(0, 60)) });
    }
    if (check.length > 200) {
      findings.push({ id: 'LONG_LINE', severity: 'low', label: 'Line over 200 chars', file: currentFile, line: lineNo, preview: check.slice(0, 60) + '…' });
    }
  }
  const counts = { high: 0, medium: 0, low: 0 };
  findings.forEach(f => { counts[f.severity] = (counts[f.severity] || 0) + 1; });
  return { findings, counts, scannedLines: Math.min(lines.length, maxLines), ok: counts.high === 0 && counts.medium === 0 };
}

export function mask(s) {
  return String(s).replace(/(github_pat_|gh[pousr]_|sk-(?:proj-|ant-|live-)?|AKIA|Bearer\s+)[A-Za-z0-9._-]{8,}/gi, '$1••••••••');
}
export function formatText(report) {
  const lines = [`Scanned ${report.scannedLines} lines · high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low}`];
  report.findings.slice(0, 100).forEach(f => lines.push(`[${f.severity.toUpperCase()}] ${f.id} ${f.file}:${f.line} — ${f.label}: ${f.preview}`));
  if (report.findings.length > 100) lines.push(`… +${report.findings.length - 100} more (use --json)`);
  return lines.join('\n');
}
export function formatJson(report) { return JSON.stringify(report, null, 2); }
