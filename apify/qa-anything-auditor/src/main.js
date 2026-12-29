import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Actor } from 'apify';
import { chromium } from 'playwright';
import { runQa, renderSpec, renderMarkdown, buildSarif } from 'qa-anything';

await Actor.init();

const input = (await Actor.getInput()) || {};
const rawUrl = String(input.url || 'https://example.com').trim();
const targetUrl = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
const maxPages = Math.min(25, Math.max(1, Number(input.maxPages) || 5));
const maxDepth = Math.min(5, Math.max(1, Number(input.maxDepth) || 2));
const allowMutations = Boolean(input.allowMutations);

const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-anything-apify-'));

const report = await runQa(targetUrl, {
  chromium,
  outDir,
  maxPages,
  maxDepth,
  headless: true,
  mutations: allowMutations ? true : false,
  mobile: true,
  checkExternal: false,
  log: (msg) => console.log(`[qa-anything] ${msg}`),
});

const playwrightSpec = renderSpec(report);
const markdownReport = renderMarkdown(report);
const sarifReport = buildSarif(report);

await Actor.setValue('PLAYWRIGHT_REGRESSION.spec.ts', playwrightSpec, { contentType: 'text/plain' });
await Actor.setValue('QA_REPORT.md', markdownReport, { contentType: 'text/markdown' });
await Actor.setValue('QA_REPORT.sarif.json', sarifReport);

await Actor.charge({ eventName: 'page-audited', count: Math.max(1, report.pages.length) }).catch(() => {});

if (report.bugs.length > 0) {
  await Actor.pushData(
    report.bugs.map((b) => ({
      score: report.score,
      severity: b.severity,
      type: b.type,
      title: b.title,
      page: b.page,
      detail: b.detail,
    })),
  );
} else {
  await Actor.pushData([
    {
      score: report.score,
      severity: 'none',
      type: 'clean',
      title: 'Zero defects detected across crawled pages',
      page: targetUrl,
      pagesCrawled: report.pages.length,
    },
  ]);
}

fs.rmSync(outDir, { recursive: true, force: true });
await Actor.exit();
