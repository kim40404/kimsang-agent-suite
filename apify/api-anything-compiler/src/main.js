import { Actor } from 'apify';
import {
  extractSamples,
  detectAuth,
  inferEndpoints,
  summarize,
  envPrefixFor,
  genOpenApi,
  genDts,
  genPythonClient,
  genMcpServer,
} from 'api-anything-cli';

await Actor.init();

const input = (await Actor.getInput()) || {};
const apiName = String(input.apiName || 'shop-api')
  .toLowerCase()
  .replace(/[^a-z0-9-]+/g, '-');

let entries = input.harJson?.log?.entries;
if (!Array.isArray(entries) || entries.length === 0) {
  const rawSamples =
    Array.isArray(input.endpointSamples) && input.endpointSamples.length > 0
      ? input.endpointSamples
      : [
          {
            method: 'GET',
            url: 'https://api.demo-shop.example/v1/products?limit=10',
            responseJson: {
              items: [{ id: 'prod_1', name: 'Mechanical Keyboard', priceUsd: 129.0, inStock: true }],
              total: 1,
            },
          },
          {
            method: 'GET',
            url: 'https://api.demo-shop.example/v1/products/prod_1',
            responseJson: { id: 'prod_1', name: 'Mechanical Keyboard', priceUsd: 129.0, inStock: true },
          },
        ];
  entries = rawSamples.map((s) => ({
    request: {
      method: String(s.method || 'GET').toUpperCase(),
      url: String(s.url || 'https://api.example.com/v1/items'),
      headers: [{ name: 'Accept', value: 'application/json' }],
    },
    response: {
      status: Number(s.status || 200),
      headers: [{ name: 'Content-Type', value: 'application/json' }],
      content: {
        mimeType: 'application/json',
        text: JSON.stringify(s.responseJson ?? { ok: true }),
      },
    },
  }));
}

const samples = extractSamples(entries);
const auth = detectAuth(samples);
const endpoints = inferEndpoints(samples);
const mainHost = samples.length > 0 ? new URL(samples[0].url).host : 'api.example.com';

const meta = {
  slug: apiName,
  title: mainHost,
  source: 'apify-input.har',
  envPrefix: envPrefixFor(apiName),
  ...summarize(endpoints, auth),
};

const openApiObj = genOpenApi(endpoints, meta);
const dtsStr = genDts(endpoints, meta);
const pyStr = genPythonClient(endpoints, meta);
const mcpStr = genMcpServer(meta);

await Actor.setValue('OPENAPI.json', openApiObj);
await Actor.setValue('TYPES.d.ts', dtsStr, { contentType: 'text/plain' });
await Actor.setValue('CLIENT.py', pyStr, { contentType: 'text/plain' });
await Actor.setValue('MCP_SERVER.mjs', mcpStr, { contentType: 'text/plain' });

await Actor.charge({ eventName: 'api-compiled', count: 1 }).catch(() => {});
await Actor.pushData({
  apiName,
  host: mainHost,
  authTypes: auth.map((a) => a.type),
  endpointCount: endpoints.length,
  endpoints: endpoints.map((e) => ({ name: e.name, method: e.method, path: e.path })),
  artifactsInKeyValueStore: ['OPENAPI.json', 'TYPES.d.ts', 'CLIENT.py', 'MCP_SERVER.mjs'],
});

await Actor.exit();
