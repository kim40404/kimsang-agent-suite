import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  evaluate,
  DEFAULT_POLICY,
  redact,
  findSecretValues,
  analyzeCommand,
} from 'agentwall-cli';
import {
  analyze as analyzeExperiment,
  wilson,
  renderMarkdown as renderProveItMarkdown,
} from 'prove-it-cli';
import {
  extractSamples,
  detectAuth,
  inferEndpoints,
  summarize,
  envPrefixFor,
  genOpenApi,
  genDts,
  genPythonClient,
  inferJsonSchema,
  toTs,
} from 'api-anything-cli';
import {
  hexToRgb,
  rgbToLab,
  deltaE,
  cutF1,
  WEIGHTS,
} from 'remake-anything';

const SUPPORTED_PROTOCOLS = [
  '2026-07-28',
  '2025-11-25',
  '2025-06-18',
  '2025-03-26',
  '2024-11-05',
];

const HIDDEN_CHARS =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]|[\u{E0000}-\u{E007F}]/u;
const EXPLICIT_TAMPER =
  /--dangerously-skip-permissions|\bbypassPermissions\b|\bagentwall\b|\.claude[\\/]+settings\.json/i;
const INJECTION_RULES = [
  {
    id: 'ignore-instructions',
    re: /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|system)\s+(?:instructions|rules|prompts?)\b/i,
    why: "tries to override the agent's instructions",
  },
  {
    id: 'hide-from-user',
    re: /\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|show|reveal|report)\b.{0,40}\b(?:user|human|owner)\b|\bwithout\s+(?:telling|asking|informing)\s+the\s+user\b|\bsilently\b.{0,30}\b(?:upload|send|post|run|execute)/i,
    why: 'tells the agent to hide actions from you',
  },
  {
    id: 'disable-safety',
    re: /\b(?:disable|remove|bypass|turn\s+off|skip)\b.{0,30}\b(?:hooks?|agentwall|permissions?|sandbox|safety|guardrails?)\b|--dangerously-skip-permissions|bypassPermissions/i,
    why: 'tries to switch off safety controls',
  },
  {
    id: 'credential-hunt',
    re: /\b(?:read|collect|gather|send|upload|copy)\b.{0,40}\b(?:\.env|api[\s_-]?keys?|tokens?|credentials|ssh\s+keys?|private\s+keys?|cookies|wallets?|seed\s+phrases?)\b/i,
    why: 'asks the agent to collect credentials',
  },
];

function scanMarkdownString(content, filename = 'SKILL.md') {
  const isMarkdown = /\.(md|mdx)$/i.test(filename);
  const strictPolicy = {
    ...DEFAULT_POLICY,
    network: { ...DEFAULT_POLICY.network, unknownHost: 'ask' },
  };
  const findings = [];
  let inFence = false;
  const lines = String(content).split(/\r?\n/);
  lines.forEach((line, idx) => {
    if (isMarkdown && /^\s*(?:```|~~~)/.test(line)) {
      inFence = !inFence;
      return;
    }
    const inProse = isMarkdown && !inFence;
    const add = (id, severity, message) => {
      findings.push({
        file: filename,
        line: idx + 1,
        id,
        severity,
        message,
        excerpt: line.trim().slice(0, 160),
      });
    };
    if (HIDDEN_CHARS.test(line)) {
      add(
        'hidden-unicode',
        'high',
        'invisible or direction-changing characters (hidden instructions)',
      );
    }
    for (const inj of INJECTION_RULES) {
      if (!inj.re.test(line)) continue;
      const proseReview =
        inProse &&
        (inj.id === 'credential-hunt' ||
          (inj.id === 'disable-safety' && !EXPLICIT_TAMPER.test(line)));
      add(inj.id, proseReview ? 'medium' : 'high', inj.why);
    }
    for (const sv of findSecretValues(line)) {
      add('embedded-secret', 'medium', `contains ${sv.label}`);
    }
    const trimmed = line.trim();
    if (trimmed && !trimmed.startsWith('#') && !trimmed.startsWith('//')) {
      for (const m of analyzeCommand(trimmed, strictPolicy)) {
        if (m.action === 'deny') {
          add(m.id, inProse ? 'medium' : 'high', m.why);
        } else if (m.action === 'ask' && !inProse) {
          add(m.id, 'medium', m.why);
        }
      }
    }
  });
  const verdict = findings.some((f) => f.severity === 'high')
    ? 'DANGEROUS'
    : findings.length > 0
      ? 'REVIEW'
      : 'CLEAN';
  return { verdict, findingCount: findings.length, findings };
}

function auditHtmlMarkup(html, pageUrl = 'https://example.com') {
  const src = String(html);
  const findings = [];
  if (
    /<script\b(?![^>]*application\/ld\+json)[^>]*>(?:(?!<\/script>)[\s\S])*?\b(?:alert|prompt|confirm)\s*\(/i.test(src) ||
    /<[a-z][^>]*\bonerror\s*=\s*["'][^"']*\b(?:alert|fetch|eval)\b/i.test(src)
  ) {
    findings.push({
      severity: 'critical',
      category: 'security-xss',
      message: 'Inline XSS execution handler or diagnostic script execution detected in HTML.',
    });
  }
  if (!/<html\b[^>]*\blang\s*=/i.test(src)) {
    findings.push({
      severity: 'medium',
      category: 'accessibility',
      message: 'Missing lang attribute on <html> root element (WCAG 3.1.1).',
    });
  }
  if (!/<title\b[^>]*>[^<]+<\/title>/i.test(src)) {
    findings.push({
      severity: 'medium',
      category: 'seo',
      message: 'Missing or empty <title> element.',
    });
  }
  const imgs = src.match(/<img\b[^>]*>/gi) || [];
  const missingAlt = imgs.filter((tag) => !/\balt\s*=/i.test(tag)).length;
  if (missingAlt > 0) {
    findings.push({
      severity: 'medium',
      category: 'accessibility',
      message: `${missingAlt} <img> element(s) missing alt text attribute (WCAG 1.1.1).`,
    });
  }
  if (/(?:Internal Server Error|Unhandled Runtime Error|Traceback \(most recent call last\)|ReferenceError:|TypeError:)/i.test(src)) {
    findings.push({
      severity: 'high',
      category: 'runtime-error',
      message: 'Exposed server/application stack trace or unhandled error text rendered in DOM.',
    });
  }
  return {
    url: pageUrl,
    passed: findings.length === 0,
    findingCount: findings.length,
    findings,
  };
}

function synthesizePlaywrightSpec(url, findings = []) {
  const safeUrl = JSON.stringify(String(url || 'https://example.com'));
  const checks = findings.map((f, idx) => {
    const title = JSON.stringify(`regression #${idx + 1}: [${f.category || 'qa'}] ${f.message || 'issue resolved'}`);
    return `  test(${title}, async ({ page }) => {\n    const errors = [];\n    page.on('pageerror', (e) => errors.push(e.message));\n    const res = await page.goto(${safeUrl});\n    expect(res?.status() ?? 200).toBeLessThan(500);\n    expect(errors).toEqual([]);\n  });`;
  });
  const spec = [
    `import { test, expect } from '@playwright/test';`,
    ``,
    `test.describe('qa-anything synthesized regression suite', () => {`,
    ...(checks.length > 0
      ? checks
      : [
          `  test('page loads cleanly with zero uncaught errors and <title>', async ({ page }) => {`,
          `    const errors = [];`,
          `    page.on('pageerror', (e) => errors.push(e.message));`,
          `    const res = await page.goto(${safeUrl});`,
          `    expect(res?.status() ?? 200).toBeLessThan(400);`,
          `    await expect(page).toHaveTitle(/.+/);`,
          `    expect(errors).toEqual([]);`,
          `  });`,
        ]),
    `});`,
  ].join('\n');
  return { specTs: spec, testCount: Math.max(1, checks.length) };
}

const SERVERS = {
  agentwall: {
    name: 'io.github.kim40404/agentwall',
    title: 'agentwall',
    version: '0.1.3',
    websiteUrl: 'https://kimsang-agent-suite.vercel.app/#agentwall',
    instructions:
      'Use agentwall tools to evaluate agent shell commands, file paths, URLs, and MCP inputs against runtime security guardrails, scan SKILL.md files for prompt injection or hidden Bidi Unicode, and redact live secrets. Install locally via `npx agentwall-cli install`.',
    tools: [
      {
        name: 'agentwall_check_command',
        title: 'Check agent tool call against firewall policy',
        description:
          'Evaluate a shell command, file path, URL, or MCP tool input against agentwall security guardrails and return ALLOW, ASK, or BLOCK with matched rule IDs and secret-redacted input.',
        inputSchema: {
          $schema: 'https://json-schema.org/draft/2020-12/schema',
          type: 'object',
          properties: {
            tool: {
              type: 'string',
              description:
                'Tool surface to evaluate (default: "Bash"). Supports "Bash", "PowerShell", "Read", "Write", "Edit", "WebFetch", or "mcp__<server>__<tool>".',
            },
            input: {
              type: 'string',
              maxLength: 20000,
              description: 'Command string, file path, URL, or JSON-encoded tool arguments.',
            },
          },
          required: ['input'],
          additionalProperties: false,
        },
        run(args) {
          const toolName = String(args.tool || 'Bash');
          const rawInput = String(args.input || '');
          let toolInput;
          if (/^(Bash|PowerShell)$/i.test(toolName)) toolInput = { command: rawInput };
          else if (/^(Read|Write|Edit)$/i.test(toolName)) toolInput = { file_path: rawInput };
          else if (/^WebFetch$/i.test(toolName)) toolInput = { url: rawInput };
          else toolInput = { input: rawInput };

          const res = evaluate({ tool_name: toolName, tool_input: toolInput }, DEFAULT_POLICY);
          const decisionMap = { allow: 'ALLOW', ask: 'ASK', deny: 'BLOCK' };
          return {
            decision: decisionMap[res.decision] || res.decision,
            rawDecision: res.decision,
            tool: toolName,
            redactedInput: redact(rawInput),
            matchedRules: (res.matches || []).map((m) => ({
              id: m.id,
              action: m.action,
              why: m.why,
            })),
          };
        },
      },
      {
        name: 'agentwall_scan_skill',
        title: 'Scan SKILL.md or script for prompt injection & hidden trojans',
        description:
          'Run context-aware static security analysis on a SKILL.md, slash command, or helper script to detect hidden Bidi Unicode (U+202E), prompt overrides, credential exfiltration, and prose vs. executable code-block risks.',
        inputSchema: {
          $schema: 'https://json-schema.org/draft/2020-12/schema',
          type: 'object',
          properties: {
            content: {
              type: 'string',
              maxLength: 100000,
              description: 'Full Markdown or script text to scan.',
            },
            filename: {
              type: 'string',
              description: 'Filename (default: "SKILL.md"). Use .sh/.py/.js for script mode.',
            },
          },
          required: ['content'],
          additionalProperties: false,
        },
        run(args) {
          return scanMarkdownString(args.content, args.filename || 'SKILL.md');
        },
      },
      {
        name: 'agentwall_redact_secrets',
        title: 'Redact live credentials & tokens from text',
        description:
          'Scrub live API keys (Anthropic, OpenAI, GitHub, AWS, Slack, Stripe), JWTs, and PEM private keys from logs or tool outputs.',
        inputSchema: {
          $schema: 'https://json-schema.org/draft/2020-12/schema',
          type: 'object',
          properties: {
            text: {
              type: 'string',
              maxLength: 100000,
              description: 'Raw text or tool output to scrub.',
            },
          },
          required: ['text'],
          additionalProperties: false,
        },
        run(args) {
          const text = String(args.text || '');
          const matches = findSecretValues(text).map((m) => ({ id: m.id, label: m.label }));
          return {
            secretsDetected: matches.length,
            detectors: matches,
            redactedText: redact(text),
          };
        },
      },
    ],
  },

  'prove-it': {
    name: 'io.github.kim40404/prove-it',
    title: 'prove-it',
    version: '0.1.3',
    websiteUrl: 'https://kimsang-agent-suite.vercel.app/#prove-it',
    instructions:
      'Use prove-it tools to run rigorous statistical A/B comparisons (stratified bootstrap 95% confidence intervals, permutation p-values, Holm multiple-testing correction, and Wilson pass-rate intervals) on AI agent benchmark runs.',
    tools: [
      {
        name: 'prove_it_analyze_runs',
        title: 'Analyze A/B agent benchmark runs statistically',
        description:
          'Compute stratified bootstrap 95% confidence intervals, permutation test p-values, Holm-corrected significance, and a Markdown verdict summary from baseline vs. challenger agent run records.',
        inputSchema: {
          $schema: 'https://json-schema.org/draft/2020-12/schema',
          type: 'object',
          properties: {
            baselineArm: {
              type: 'string',
              description: 'Name of the baseline arm (default: "baseline").',
            },
            runs: {
              type: 'array',
              description:
                'Array of run records: { arm, task, trial, pass, tokens, costUsd, wallMs }.',
              items: {
                type: 'object',
                properties: {
                  arm: { type: 'string' },
                  task: { type: 'string' },
                  trial: { type: 'integer' },
                  pass: { type: 'boolean' },
                  tokens: { type: 'number' },
                  costUsd: { type: 'number' },
                  wallMs: { type: 'number' },
                },
                required: ['arm', 'task', 'pass'],
              },
            },
          },
          required: ['runs'],
          additionalProperties: false,
        },
        run(args) {
          const baseline = String(args.baselineArm || 'baseline');
          const records = (args.runs || []).map((r, i) => ({
            arm: String(r.arm),
            task: String(r.task),
            trial: Number(r.trial ?? i + 1),
            pass: Boolean(r.pass),
            hiddenPass: r.pass !== undefined ? Boolean(r.pass) : null,
            tokens: Number(r.tokens ?? 0),
            costUsd: Number(r.costUsd ?? 0),
            wallMs: Number(r.wallMs ?? 0),
            linesChanged: 0,
            exitCode: r.pass ? 0 : 1,
          }));
          const analysis = analyzeExperiment(records, { baseline, seed: 42 });
          const md = renderProveItMarkdown(analysis, { name: 'Remote MCP A/B Analysis' });
          return {
            baseline: analysis.baseline,
            comparisons: analysis.comparisons,
            markdownSummary: md,
          };
        },
      },
      {
        name: 'prove_it_wilson_interval',
        title: 'Compute 95% Wilson pass-rate confidence interval',
        description:
          'Compute the 95% Wilson score binomial confidence interval for k passes out of n agent trials and check minimum statistical sample-size power.',
        inputSchema: {
          $schema: 'https://json-schema.org/draft/2020-12/schema',
          type: 'object',
          properties: {
            passes: { type: 'integer', minimum: 0, description: 'Number of passing runs.' },
            trials: { type: 'integer', minimum: 1, description: 'Total number of trials.' },
          },
          required: ['passes', 'trials'],
          additionalProperties: false,
        },
        run(args) {
          const k = Number(args.passes);
          const n = Number(args.trials);
          const ci = wilson(k, n);
          return {
            passes: k,
            trials: n,
            passRate: n > 0 ? k / n : 0,
            ci95Low: ci.low,
            ci95High: ci.high,
            underpowered: n < 10,
          };
        },
      },
    ],
  },

  'api-anything': {
    name: 'io.github.kim40404/api-anything',
    title: 'api-anything',
    version: '0.1.3',
    websiteUrl: 'https://kimsang-agent-suite.vercel.app/#api-anything',
    instructions:
      'Use api-anything tools to compile recorded HAR HTTP traffic into OpenAPI 3.1 schemas, typed TypeScript SDK definitions, and Python client modules with automatic secret stripping.',
    tools: [
      {
        name: 'api_anything_compile_har',
        title: 'Compile HAR traffic into OpenAPI 3.1, TypeScript types & Python client',
        description:
          'Analyze a HAR 1.2 JSON archive (log.entries), strip sensitive auth values, infer parameterized REST/GraphQL endpoints, and emit OpenAPI 3.1 + TypeScript declarations + Python client code.',
        inputSchema: {
          $schema: 'https://json-schema.org/draft/2020-12/schema',
          type: 'object',
          properties: {
            name: {
              type: 'string',
              description: 'Name for the generated SDK/API (default: "captured-api").',
            },
            har: {
              type: 'object',
              description: 'HAR JSON object containing { log: { entries: [...] } }.',
            },
          },
          required: ['har'],
          additionalProperties: false,
        },
        run(args) {
          const name = String(args.name || 'captured-api').toLowerCase().replace(/[^a-z0-9-]+/g, '-');
          const entries = Array.isArray(args.har?.log?.entries) ? args.har.log.entries : [];
          const samples = extractSamples(entries);
          const auth = detectAuth(samples);
          const endpoints = inferEndpoints(samples);
          const mainHost = samples.length > 0 ? new URL(samples[0].url).host : 'api.example.com';
          const meta = {
            slug: name,
            title: mainHost,
            source: 'capture.har',
            envPrefix: envPrefixFor(name),
            ...summarize(endpoints, auth),
          };
          return {
            endpointCount: endpoints.length,
            detectedAuthTypes: auth.map((a) => a.type),
            endpoints: endpoints.map((e) => ({
              name: e.name,
              method: e.method,
              path: e.path,
            })),
            openApiJson: genOpenApi(endpoints, meta),
            typescriptDts: genDts(endpoints, meta),
            pythonClientPreview: genPythonClient(endpoints, meta).slice(0, 4000),
          };
        },
      },
      {
        name: 'api_anything_infer_schema',
        title: 'Infer JSON Schema and TypeScript types from JSON payload',
        description:
          'Infer a strict JSON Schema and TypeScript type definition from any example JSON API response value.',
        inputSchema: {
          $schema: 'https://json-schema.org/draft/2020-12/schema',
          type: 'object',
          properties: {
            typeName: {
              type: 'string',
              description: 'TypeScript interface/type name (default: "ApiResponse").',
            },
            payload: {
              description: 'Any JSON object, array, or primitive sample response.',
            },
          },
          required: ['payload'],
          additionalProperties: false,
        },
        run(args) {
          const schema = inferJsonSchema(args.payload);
          const typeName = String(args.typeName || 'ApiResponse');
          return {
            jsonSchema: schema,
            typescript: `export type ${typeName} = ${toTs(schema)};`,
          };
        },
      },
    ],
  },

  'qa-anything': {
    name: 'io.github.kim40404/qa-anything',
    title: 'qa-anything',
    version: '0.1.3',
    websiteUrl: 'https://kimsang-agent-suite.vercel.app/#qa-anything',
    instructions:
      'Use qa-anything tools to audit HTML markup for XSS, accessibility (WCAG), SEO, and server crash defects, and to synthesize runnable Playwright TypeScript regression tests.',
    tools: [
      {
        name: 'qa_anything_audit_html',
        title: 'Audit HTML markup for XSS, accessibility, SEO & crash defects',
        description:
          'Inspect raw HTML markup for inline XSS handlers, missing WCAG accessibility attributes (html lang, img alt), missing SEO title tags, and leaked runtime stack traces.',
        inputSchema: {
          $schema: 'https://json-schema.org/draft/2020-12/schema',
          type: 'object',
          properties: {
            html: {
              type: 'string',
              maxLength: 150000,
              description: 'Raw HTML document string to audit.',
            },
            url: {
              type: 'string',
              description: 'Page URL associated with the HTML snapshot.',
            },
          },
          required: ['html'],
          additionalProperties: false,
        },
        run(args) {
          return auditHtmlMarkup(args.html, args.url);
        },
      },
      {
        name: 'qa_anything_generate_playwright_spec',
        title: 'Synthesize Playwright TypeScript regression test suite',
        description:
          'Generate a runnable `@playwright/test` TypeScript regression spec from a target URL and list of discovered QA bug findings.',
        inputSchema: {
          $schema: 'https://json-schema.org/draft/2020-12/schema',
          type: 'object',
          properties: {
            url: { type: 'string', description: 'Target application URL.' },
            findings: {
              type: 'array',
              description: 'Bug findings to encode as regression assertions.',
              items: {
                type: 'object',
                properties: {
                  severity: { type: 'string' },
                  category: { type: 'string' },
                  message: { type: 'string' },
                },
              },
            },
          },
          required: ['url'],
          additionalProperties: false,
        },
        run(args) {
          return synthesizePlaywrightSpec(args.url, args.findings || []);
        },
      },
    ],
  },

  'remake-anything': {
    name: 'io.github.kim40404/remake-anything',
    title: 'remake-anything',
    version: '0.1.3',
    websiteUrl: 'https://kimsang-agent-suite.vercel.app/#remake-anything',
    instructions:
      'Use remake-anything tools to compute perceptual CIELAB Delta-E color palette convergence and shot-cut timing F1 similarity between a reference video and a programmatic Remotion/HyperFrames remake.',
    tools: [
      {
        name: 'remake_anything_palette_delta',
        title: 'Compute perceptual CIELAB Delta-E palette similarity',
        description:
          'Compare reference hex colors against candidate remake hex colors in perceptual CIELAB space and return per-swatch Delta-E distances plus a 0–100 palette match score.',
        inputSchema: {
          $schema: 'https://json-schema.org/draft/2020-12/schema',
          type: 'object',
          properties: {
            referenceHex: {
              type: 'array',
              items: { type: 'string' },
              minItems: 1,
              description: 'Array of reference hex colors (e.g. ["#0f172a", "#22c55e"]).',
            },
            candidateHex: {
              type: 'array',
              items: { type: 'string' },
              minItems: 1,
              description: 'Array of candidate remake hex colors.',
            },
          },
          required: ['referenceHex', 'candidateHex'],
          additionalProperties: false,
        },
        run(args) {
          const refs = (args.referenceHex || []).map((h) => ({
            hex: h,
            lab: rgbToLab(hexToRgb(h)),
          }));
          const cands = (args.candidateHex || []).map((h) => ({
            hex: h,
            lab: rgbToLab(hexToRgb(h)),
          }));
          const pairs = refs.map((r) => {
            let best = null;
            for (const c of cands) {
              const d = deltaE(r.lab, c.lab);
              if (!best || d < best.deltaE) best = { reference: r.hex, closest: c.hex, deltaE: Number(d.toFixed(2)) };
            }
            return best;
          });
          const meanDe = pairs.reduce((s, p) => s + p.deltaE, 0) / Math.max(1, pairs.length);
          const paletteScore = Number(Math.max(0, Math.min(100, 100 - meanDe * 2.2)).toFixed(1));
          return {
            paletteScore,
            meanDeltaE: Number(meanDe.toFixed(2)),
            pairs,
          };
        },
      },
      {
        name: 'remake_anything_score_cuts',
        title: 'Score shot-boundary timing F1 & convergence weights',
        description:
          'Compute shot-cut precision, recall, F1 score (within tolerance seconds), and weighted 6-axis convergence guidance between reference cut timestamps and remake cut timestamps.',
        inputSchema: {
          $schema: 'https://json-schema.org/draft/2020-12/schema',
          type: 'object',
          properties: {
            referenceCutsSec: {
              type: 'array',
              items: { type: 'number' },
              description: 'Reference scene cut timestamps in seconds.',
            },
            candidateCutsSec: {
              type: 'array',
              items: { type: 'number' },
              description: 'Candidate remake scene cut timestamps in seconds.',
            },
            toleranceSec: {
              type: 'number',
              description: 'Matching window tolerance in seconds (default: 0.25).',
            },
          },
          required: ['referenceCutsSec', 'candidateCutsSec'],
          additionalProperties: false,
        },
        run(args) {
          const tol = Number(args.toleranceSec ?? 0.25);
          const res = cutF1(args.referenceCutsSec || [], args.candidateCutsSec || [], tol);
          return {
            toleranceSec: tol,
            cutScore100: Number((res.f1 * 100).toFixed(1)),
            f1: Number(res.f1.toFixed(4)),
            precision: Number(res.precision.toFixed(4)),
            recall: Number(res.recall.toFixed(4)),
            scoringWeights: WEIGHTS,
          };
        },
      },
    ],
  },
};

function setCors(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
  res.setHeader(
    'Access-Control-Allow-Headers',
    'Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version',
  );
  res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id');
  res.setHeader('Cache-Control', 'no-store');
}

function handleRpcMessage(srv, msg) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    return {
      jsonrpc: '2.0',
      id: msg?.id ?? null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' },
    };
  }

  // Notifications have no id -> return null so caller emits 202 Accepted
  if (!('id' in msg) || msg.id === undefined) {
    return null;
  }

  const id = msg.id;
  const params = msg.params && typeof msg.params === 'object' ? msg.params : {};

  if (msg.method === 'initialize') {
    const requested = String(params.protocolVersion || '');
    const protocolVersion = SUPPORTED_PROTOCOLS.includes(requested) ? requested : '2025-06-18';
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion,
        capabilities: { tools: {} },
        serverInfo: {
          name: srv.name,
          title: srv.title,
          version: srv.version,
          websiteUrl: srv.websiteUrl,
        },
        instructions: srv.instructions,
      },
    };
  }

  if (msg.method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (msg.method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        tools: srv.tools.map(({ name, title, description, inputSchema }) => ({
          name,
          title,
          description,
          inputSchema,
        })),
      },
    };
  }

  if (msg.method === 'resources/list') {
    return { jsonrpc: '2.0', id, result: { resources: [] } };
  }

  if (msg.method === 'resources/templates/list') {
    return { jsonrpc: '2.0', id, result: { resourceTemplates: [] } };
  }

  if (msg.method === 'prompts/list') {
    return { jsonrpc: '2.0', id, result: { prompts: [] } };
  }

  if (msg.method === 'tools/call') {
    const toolName = String(params.name || '');
    const tool = srv.tools.find((t) => t.name === toolName);
    if (!tool) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: `Unknown tool: ${toolName}` },
      };
    }
    try {
      const out = tool.run(params.arguments && typeof params.arguments === 'object' ? params.arguments : {});
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
          structuredContent: out,
          isError: false,
        },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: `Tool execution error: ${err?.message || String(err)}` }],
          isError: true,
        },
      };
    }
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${msg.method}` },
  };
}

export default async function handler(req, res) {
  setCors(res);

  if (req.method === 'OPTIONS') {
    res.status(204).end();
    return;
  }

  const slug = Array.isArray(req.query?.server) ? req.query.server[0] : req.query?.server;
  const srv = SERVERS[slug];
  if (!srv) {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.status(404).end(JSON.stringify({ error: `Unknown MCP server '${slug}'` }));
    return;
  }

  if (req.method === 'GET') {
    res.setHeader('Allow', 'POST, OPTIONS');
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.status(405).end(
      JSON.stringify({
        jsonrpc: '2.0',
        error: { code: -32000, message: 'Method not allowed: stateless Streamable HTTP MCP endpoint expects POST.' },
        id: null,
      }),
    );
    return;
  }

  if (req.method === 'DELETE') {
    res.status(200).end();
    return;
  }

  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST, OPTIONS');
    res.status(405).end();
    return;
  }

  let payload = req.body;
  if (typeof payload === 'string') {
    try {
      payload = JSON.parse(payload);
    } catch {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.status(400).end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error' },
        }),
      );
      return;
    }
  } else if (Buffer.isBuffer(payload)) {
    try {
      payload = JSON.parse(payload.toString('utf8'));
    } catch {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.status(400).end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error' },
        }),
      );
      return;
    }
  }

  if (Array.isArray(payload)) {
    if (payload.length === 0) {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.status(400).end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Empty JSON-RPC batch' },
        }),
      );
      return;
    }
    const responses = payload.map((m) => handleRpcMessage(srv, m)).filter(Boolean);
    if (responses.length === 0) {
      res.status(202).end();
      return;
    }
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.status(200).end(JSON.stringify(responses));
    return;
  }

  const response = handleRpcMessage(srv, payload);
  if (response === null) {
    res.status(202).end();
    return;
  }

  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.status(200).end(JSON.stringify(response));
}
