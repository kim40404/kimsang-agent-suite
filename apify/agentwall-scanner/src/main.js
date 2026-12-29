import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Actor } from 'apify';
import { evaluate, DEFAULT_POLICY, redact, scanPaths, scanVerdict } from 'agentwall-cli';

await Actor.init();

const input = (await Actor.getInput()) || {};
const skillUrls = Array.isArray(input.skillUrls) ? input.skillUrls : [];
const commands = Array.isArray(input.commandsToCheck) ? input.commandsToCheck : [];
const inlineMd = typeof input.markdownContent === 'string' ? input.markdownContent.trim() : '';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentwall-apify-'));
const results = [];

for (const url of skillUrls) {
  try {
    const resp = await fetch(url, { redirect: 'follow' });
    if (!resp.ok) {
      results.push({ type: 'skill_url', target: url, error: `HTTP ${resp.status}` });
      continue;
    }
    const text = await resp.text();
    const fname = path.basename(new URL(url).pathname) || 'SKILL.md';
    const fpath = path.join(tmpDir, fname);
    fs.writeFileSync(fpath, text, 'utf8');
    const findings = scanPaths([fpath]);
    const verdict = scanVerdict(findings);
    results.push({
      type: 'skill_url',
      target: url,
      verdict,
      findingCount: findings.length,
      findings: findings.map((f) => ({ line: f.line, id: f.id, severity: f.severity, message: f.message, excerpt: f.excerpt })),
    });
  } catch (err) {
    results.push({ type: 'skill_url', target: url, error: err?.message || String(err) });
  }
}

if (inlineMd) {
  const fpath = path.join(tmpDir, 'INLINE_SKILL.md');
  fs.writeFileSync(fpath, inlineMd, 'utf8');
  const findings = scanPaths([fpath]);
  results.push({
    type: 'inline_markdown',
    target: 'INLINE_SKILL.md',
    verdict: scanVerdict(findings),
    findingCount: findings.length,
    findings: findings.map((f) => ({ line: f.line, id: f.id, severity: f.severity, message: f.message, excerpt: f.excerpt })),
  });
}

for (const cmd of commands) {
  const ev = evaluate({ tool_name: 'Bash', tool_input: { command: String(cmd) } }, DEFAULT_POLICY);
  const map = { allow: 'ALLOW', ask: 'ASK', deny: 'BLOCK' };
  results.push({
    type: 'command_firewall_check',
    target: redact(String(cmd)),
    verdict: map[ev.decision] || ev.decision,
    matchedRules: (ev.matches || []).map((m) => ({ id: m.id, action: m.action, why: m.why })),
  });
}

await Actor.charge({ eventName: 'security-item-scanned', count: Math.max(1, results.length) }).catch(() => {});
await Actor.pushData(results);
await Actor.setValue('SUMMARY', { totalChecked: results.length, results });

fs.rmSync(tmpDir, { recursive: true, force: true });
await Actor.exit();
