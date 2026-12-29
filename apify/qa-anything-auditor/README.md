# QA-Anything — Autonomous Web QA, XSS Fuzzer & Playwright Test Generator

Powered by [`qa-anything`](https://github.com/kim40404/qa-anything). Crawls web applications in headless Chromium to detect HTTP 500s, console crashes, broken links, 390px mobile horizontal overflow, WCAG accessibility gaps, and optional form XSS fuzzing, then outputs:
- `PLAYWRIGHT_REGRESSION.spec.ts` (Ready-to-run Playwright TypeScript test suite)
- `QA_REPORT.sarif.json` (GitHub Code Scanning SARIF 2.1.0 report)
- `QA_REPORT.md` (Human-readable summary with health score 0–100)
