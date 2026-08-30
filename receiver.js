const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const HMAC_SECRET = process.env.HMAC_SECRET || '';
const SIGNATURE_HEADER = (process.env.SIGNATURE_HEADER || 'x-signature').toLowerCase();
const MAX_HISTORY = 100;

const STANDARD_HEADERS = new Set([
  'host', 'content-length', 'content-type', 'accept', 'accept-encoding',
  'connection', 'keep-alive', 'date', 'traceparent', 'tracestate',
  'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'user-agent',
  'cache-control', 'pragma', 'cookie', 'referer', 'origin', 'sec-ch-ua',
  'sec-ch-ua-mobile', 'sec-ch-ua-platform', 'sec-fetch-site', 'sec-fetch-mode',
  'sec-fetch-dest', 'upgrade-insecure-requests', 'dnt'
]);

const requests = [];
const sseClients = new Set();

async function getPublicHttpsUrl(req) {
  if (process.env.PUBLIC_URL && process.env.PUBLIC_URL.startsWith('https://')) {
    return process.env.PUBLIC_URL.replace(/\/+$/, '');
  }

  try {
    const res = await fetch('http://127.0.0.1:4040/api/tunnels', { signal: AbortSignal.timeout(1000) });
    const data = await res.json();
    const tunnel = (data.tunnels || []).find(t => t.public_url && t.public_url.startsWith('https://'));
    if (tunnel) return tunnel.public_url.replace(/\/+$/, '');
  } catch {}

  if (req && req.headers['x-forwarded-proto'] === 'https') {
    const host = req.headers['x-forwarded-host'] || req.headers.host;
    return `https://${host}`;
  }

  const host = req ? req.headers.host : `localhost:${PORT}`;
  return `https://${host}`;
}

function detectAuthType(headers) {
  const authHeader = headers['authorization'];
  if (authHeader && /^Bearer\s+/i.test(authHeader)) {
    return { type: 'Bearer Token', detail: 'Authorization header' };
  }
  if (authHeader && /^Basic\s+/i.test(authHeader)) {
    return { type: 'Basic Auth', detail: 'Authorization header' };
  }

  for (const [key, value] of Object.entries(headers)) {
    if (typeof value === 'string' && /^sha(1|256|512)=/i.test(value)) {
      return { type: 'HMAC Signature', detail: `${key} header` };
    }
  }

  for (const key of Object.keys(headers)) {
    if (!STANDARD_HEADERS.has(key)) {
      return { type: 'Custom Header (API Key / Secret)', detail: `${key} header` };
    }
  }

  return { type: 'None detected', detail: 'no recognizable auth header present' };
}

function broadcastNewRequest(captured) {
  const message = `data: ${JSON.stringify(captured)}\n\n`;
  for (const client of sseClients) {
    try {
      client.write(message);
    } catch {
      sseClients.delete(client);
    }
  }
}

setInterval(() => {
  for (const client of sseClients) {
    try {
      client.write(': ping\n\n');
    } catch {
      sseClients.delete(client);
    }
  }
}, 15000);

const server = http.createServer((req, res) => {
  const urlObj = new URL(req.url, 'http://localhost');
  const pathname = urlObj.pathname;

  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', '*');

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  if (req.method === 'GET' && pathname === '/api/events') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      'Connection': 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write(': connected\n\n');
    sseClients.add(res);
    req.on('close', () => sseClients.delete(res));
    return;
  }

  if (req.method === 'GET' && pathname === '/api/info') {
    getPublicHttpsUrl(req).then((publicUrl) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        publicUrl,
        port: PORT,
        enforceHttps: true
      }));
    });
    return;
  }

  if (req.method === 'GET' && pathname === '/api/requests') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(requests));
    return;
  }

  if (req.method === 'POST' && pathname === '/api/clear') {
    requests.length = 0;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ success: true }));
    return;
  }

  const isHtmlRequest = (req.headers.accept || '').includes('text/html');
  if (req.method === 'GET' && (pathname === '/' || pathname === '/inspect' || (pathname === '/webhook' && isHtmlRequest))) {
    const htmlPath = path.join(__dirname, 'index.html');
    if (fs.existsSync(htmlPath)) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      fs.createReadStream(htmlPath).pipe(res);
      return;
    }
  }

  const chunks = [];
  req.on('data', (chunk) => chunks.push(chunk));

  req.on('end', () => {
    const body = Buffer.concat(chunks).toString('utf8');
    const timestamp = new Date().toISOString();
    const requestId = 'req_' + Date.now().toString(36) + '_' + Math.random().toString(36).substr(2, 5);

    console.log('\n' + '='.repeat(60));
    console.log(`[${timestamp}] ${req.method} ${req.url}`);
    console.log('-'.repeat(60));
    console.log('Headers:');
    for (const [key, value] of Object.entries(req.headers)) {
      console.log(`  ${key}: ${value}`);
    }
    const auth = detectAuthType(req.headers);
    console.log('-'.repeat(60));
    console.log(`AUTH TYPE DETECTED: ${auth.type}  (${auth.detail})`);
    console.log('-'.repeat(60));
    console.log('Body:');
    console.log(body || '(empty)');

    let hmacMatch = null;
    if (HMAC_SECRET) {
      const received = (req.headers[SIGNATURE_HEADER] || '').replace(/^sha256=/, '');
      const expected = crypto.createHmac('sha256', HMAC_SECRET).update(body).digest('hex');
      hmacMatch =
        received.length === expected.length &&
        crypto.timingSafeEqual(Buffer.from(received), Buffer.from(expected));

      console.log('-'.repeat(60));
      console.log(`HMAC check (header: ${SIGNATURE_HEADER}):`);
      console.log(`  received: ${received || '(missing)'}`);
      console.log(`  expected: ${expected}`);
      console.log(`  result:   ${hmacMatch ? 'MATCH ✅' : 'MISMATCH ❌'}`);
    }

    const params = urlObj.searchParams;
    const forcedStatus = parseInt(params.get('status'), 10);
    const statusCode = Number.isInteger(forcedStatus) && forcedStatus >= 100 && forcedStatus <= 599
      ? forcedStatus
      : 200;

    const delaySec = parseFloat(params.get('delay'));
    const delayMs = delaySec > 0 ? delaySec * 1000 : 0;

    if (statusCode !== 200) {
      console.log(`FORCED STATUS: ${statusCode} (via ?status= query param)`);
    }
    if (delayMs > 0) {
      console.log(`FORCED DELAY: ${delaySec}s before responding (via ?delay= query param)`);
    }
    console.log('='.repeat(60) + '\n');

    const captured = {
      id: requestId,
      method: req.method,
      url: req.url,
      headers: req.headers,
      body,
      auth,
      hmacMatch,
      statusCode,
      timestamp
    };

    requests.unshift(captured);
    if (requests.length > MAX_HISTORY) requests.pop();

    broadcastNewRequest(captured);

    setTimeout(() => {
      res.writeHead(statusCode, {
        'Content-Type': 'application/json',
        'X-Detected-Auth-Type': auth.type,
        'X-Detected-Auth-Detail': auth.detail,
      });
      res.end(JSON.stringify({
        received: true,
        requestId,
        detectedAuthType: auth.type,
        detectedAuthDetail: auth.detail,
        hmacMatch,
        forcedStatus: statusCode !== 200 ? statusCode : undefined,
      }));
    }, delayMs);
  });
});

server.listen(PORT, () => {
  console.log(`Webhook Receiver & Inspector listening on http://localhost:${PORT}`);
  console.log(`Open http://localhost:${PORT} in your browser to view the Web Inspector.`);
});
