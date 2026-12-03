import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { WebSocket } from 'ws';
import { isAllowedHost, isAllowedOrigin, rejectReason } from '../src/origin-guard.js';

// config.js reads the port at import, so pick one before the server module loads.
const PORT = 20000 + Math.floor(Math.random() * 20000);
process.env.CLAUDE_THING_PORT = String(PORT);

test('Host: loopback names pass, anything else does not', () => {
  for (const h of ['127.0.0.1:8790', 'localhost:8790', 'LOCALHOST:5273', '[::1]:8790', '127.0.0.1']) {
    assert.equal(isAllowedHost(h), true, h);
  }
  for (const h of [undefined, '', 'evil.example:8790', 'rebind.attacker.test', '127.0.0.1.evil.example', '0.0.0.0:8790']) {
    assert.equal(isAllowedHost(h), false, String(h));
  }
});

test('Origin: absent passes (native clients), loopback pages pass, foreign and null do not', () => {
  assert.equal(isAllowedOrigin(undefined), true);
  for (const o of ['http://127.0.0.1:8790', 'http://localhost:5273', 'https://localhost', 'http://[::1]:8790']) {
    assert.equal(isAllowedOrigin(o), true, o);
  }
  for (const o of ['https://evil.example', 'null', '', 'file://', 'http://127.0.0.1.evil.example', 'chrome-extension://abc', 'garbage']) {
    assert.equal(isAllowedOrigin(o), false, o);
  }
});

test('rejectReason checks both, Host first', () => {
  assert.equal(rejectReason({ host: '127.0.0.1:8790' }), null);
  assert.match(rejectReason({ host: 'evil.example' }), /^host/);
  assert.match(rejectReason({ host: 'localhost:8790', origin: 'https://evil.example' }), /^origin/);
});

// End to end against the real server: what a hostile page can and cannot do.
let server;
const hookEvents = [];
const heldPermissions = [];

before(async () => {
  const { createHttpServer } = await import('../src/http-server.js');
  const { createHub } = await import('../src/hub.js');
  const hub = createHub();
  server = await createHttpServer({
    hub,
    store: { count: () => 0 },
    permissionBridge: {
      pendingCount: () => 0,
      onHookRequest: (payload, res) => { heldPermissions.push(payload); res.end('{}'); },
    },
    sources: {
      onHookEvent: (event) => hookEvents.push(event),
      status: () => [],
      hooksInstalled: () => true,
    },
  });
});

after(() => server && server.close());

function request(method, path, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: PORT, method, path, headers }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
    });
    req.on('error', reject);
    req.end(method === 'POST' ? '{"session_id":"s"}' : undefined);
  });
}

function openWs(headers) {
  return new Promise((resolve) => {
    const ws = new WebSocket(`ws://127.0.0.1:${PORT}/ws`, { headers });
    ws.on('open', () => { ws.close(); resolve('open'); });
    ws.on('unexpected-response', (_req, res) => resolve(res.statusCode));
    ws.on('error', () => resolve('error'));
  });
}

test('a foreign page cannot open the hub socket', async () => {
  assert.equal(await openWs({ Origin: 'https://evil.example' }), 403);
  assert.equal(await openWs({ Origin: 'null' }), 403);
});

test('a rebound hostname cannot open the hub socket', async () => {
  assert.equal(await openWs({ Host: `evil.example:${PORT}` }), 403);
});

test('native clients and the control page still connect', async () => {
  assert.equal(await openWs({}), 'open');                                        // Swift / Node: no Origin
  assert.equal(await openWs({ Origin: `http://127.0.0.1:${PORT}` }), 'open');   // control page
  assert.equal(await openWs({ Origin: 'http://localhost:5273' }), 'open');      // Vite dev proxy
});

test('a foreign page cannot forge hook events or hold a fake permission', async () => {
  const before = hookEvents.length;
  assert.equal(await request('POST', '/hook/Stop', { Origin: 'https://evil.example' }), 403);
  assert.equal(await request('POST', '/hook/PermissionRequest', { Origin: 'https://evil.example' }), 403);
  assert.equal(await request('POST', '/api/hooks/uninstall', { Origin: 'https://evil.example' }), 403);
  assert.equal(hookEvents.length, before);
  assert.equal(heldPermissions.length, 0);
});

test('a rebound hostname cannot read status', async () => {
  assert.equal(await request('GET', '/status', { Host: `evil.example:${PORT}` }), 403);
});

test('Claude Code hooks (no Origin, loopback Host) still land', async () => {
  assert.equal(await request('POST', '/hook/Stop'), 200);
  assert.deepEqual(hookEvents.slice(-1), ['Stop']);
  assert.equal(await request('GET', '/status'), 200);
});
