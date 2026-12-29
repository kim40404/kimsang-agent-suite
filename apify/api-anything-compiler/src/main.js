import { Actor } from 'apify';
import {
  extractSamples,
  detectAuth,
  inferEndpoints,
  genOpenApi,
  genDts,
  genPythonClient,
  genMcpServer,
} from 'api-anything-cli';

await Actor.init();

const input = (await Actor.getInput()) || {};
const apiName = String(input.apiName || 'captured-api');

let harArchive = input.harJson;
if (!harArchive || !Array.isArray(harArchive?.log?.entries)) {
  const rawSamples = Array.isArray(input.endpointSamples) ? input.endpointSamples : [];
  harArchive = {
    log: {
      version: '1.2',
      entries: rawSamples.map((s) => ({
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
      })),
    },
  };
}

const samples = extractSamples(harArchive);
const auth = detectAuth(samples);
const endpoints = inferEndpoints(samples);
const baseUrl = samples.length > 0 ? new URL(samples[0].url).origin : 'https://api.example.com';

const spec = {
  name: apiName,
  baseUrl,
  envPrefix: apiName.toUpperCase().replace(/[^A-Z0-9]+/g, '_'),
  auth,
  endpoints,
};

const openApiStr = genOpenApi(spec);
const dtsStr = genDts(spec);
const pyStr = genPythonClient(spec);
const mcpStr = genMcpServer(spec);

await Actor.setValue('OPENAPI.json', JSON.parse(openApiStr));
await Actor.setValue('TYPES.d.ts', dtsStr, { contentType: 'text/plain' });
await Actor.setValue('CLIENT.py', pyStr, { contentType: 'text/plain' });
await Actor.setValue('MCP_SERVER.mjs', mcpStr, { contentType: 'text/plain' });

await Actor.charge({ eventName: 'api-compiled', count: 1 }).catch(() => {});
await Actor.pushData({
  apiName,
  baseUrl,
  detectedAuthType: auth.type,
  endpointCount: endpoints.length,
  endpoints: endpoints.map((e) => ({ name: e.name, method: e.method, path: e.pathTemplate })),
  artifactsInKeyValueStore: ['OPENAPI.json', 'TYPES.d.ts', 'CLIENT.py', 'MCP_SERVER.mjs'],
});

await Actor.exit();
