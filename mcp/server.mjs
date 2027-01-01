#!/usr/bin/env node
// `node server.mjs --stdio` for local clients; otherwise Streamable HTTP for ChatGPT and Claude.
import { realpathSync } from 'node:fs';
import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { createServer } from './tools.mjs';

const MAX_BODY = 10 * 1048576;

export function httpServer({ secret = process.env.ROE_PATH_SECRET || '', perMinute = Number(process.env.ROE_RATE_PER_MINUTE || 120) } = {}) {
  const route = secret ? '/mcp/' + secret : '/mcp';
  let windowStart = 0, count = 0; // one shared limit: behind a proxy, client addresses are not reliable
  return http.createServer(async (req, res) => {
    const send = (code, msg) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error: msg })); };
    const path = (req.url || '').split('?')[0];
    if (path === '/healthz') return send(200, 'ok');
    if (path !== route) return send(404, 'not found');
    if (req.method !== 'POST') return send(405, 'method not allowed');
    if (Date.now() - windowStart > 60000) { windowStart = Date.now(); count = 0; }
    if (++count > perMinute) return send(429, 'rate limit reached');
    try {
      const parts = []; let size = 0;
      for await (const d of req) {
        size += d.length;
        if (size > MAX_BODY) return send(413, 'request too large');
        parts.push(d);
      }
      let body;
      try { body = JSON.parse(Buffer.concat(parts).toString('utf8')); } catch { return send(400, 'invalid JSON'); }
      const server = createServer();
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
      res.on('close', () => { transport.close(); server.close(); });
      await server.connect(transport);
      await transport.handleRequest(req, res, body);
    } catch (e) {
      console.error(e.message); // never log request contents
      if (!res.headersSent) send(500, 'internal error');
    }
  });
}

if (process.argv.includes('--stdio')) {
  await createServer().connect(new StdioServerTransport());
} else if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  const port = Number(process.env.PORT || 8787);
  httpServer().listen(port, () => console.error('Roe MCP listening on :' + port + (process.env.ROE_PATH_SECRET ? '/mcp/<secret>' : '/mcp (no path secret set)')));
}
