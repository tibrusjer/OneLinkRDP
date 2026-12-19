'use strict';

// Relay wrong-PIN lockout tests. Run with: node --test relay-server/test
// Uses only Node built-ins (node:test, http, crypto) so it works in CI without npm install.

const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const crypto = require('crypto');
const path = require('path');
const { spawn } = require('child_process');

const SERVER_JS = path.join(__dirname, '..', 'server.js');

function startRelay(env) {
  return new Promise((resolve, reject) => {
    const port = 20000 + Math.floor(Math.random() * 20000);
    const child = spawn(process.execPath, [SERVER_JS], {
      env: Object.assign({}, process.env, { PORT: String(port), HOST: '127.0.0.1', RELAY_SECRET: '' }, env),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const timer = setTimeout(() => reject(new Error('relay did not start')), 5000);
    child.stdout.on('data', (d) => {
      if (String(d).includes('listening')) {
        clearTimeout(timer);
        resolve({ port, child });
      }
    });
    child.on('exit', (code) => reject(new Error('relay exited ' + code)));
  });
}

function encodeClientFrame(opcode, payload) {
  const mask = crypto.randomBytes(4);
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.from([0x80 | opcode, 0x80 | len]);
  } else {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
  }
  const masked = Buffer.alloc(len);
  for (let i = 0; i < len; i++) masked[i] = payload[i] ^ mask[i & 3];
  return Buffer.concat([header, mask, masked]);
}

/** Minimal WebSocket client: resolves { status, messages[], sendText, sendBinary, close, closed } */
function connect(port, role, room, headers) {
  return new Promise((resolve) => {
    const key = crypto.randomBytes(16).toString('base64');
    const req = http.request({
      host: '127.0.0.1',
      port,
      path: `/ws?role=${role}&room=${room}`,
      headers: Object.assign({
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Key': key,
        'Sec-WebSocket-Version': '13',
      }, headers || {}),
    });
    req.on('response', (res) => resolve({ status: res.statusCode, messages: [] }));
    req.on('upgrade', (res, socket, head) => {
      const conn = {
        status: 101,
        messages: [],
        closed: false,
        waiters: [],
        sendText(obj) { socket.write(encodeClientFrame(0x1, Buffer.from(JSON.stringify(obj)))); },
        sendBinary(buf) { socket.write(encodeClientFrame(0x2, buf)); },
        close() { try { socket.destroy(); } catch (_) {} },
        next(pred, ms) {
          return new Promise((res2, rej2) => {
            const found = conn.messages.find(pred);
            if (found) return res2(found);
            const t = setTimeout(() => rej2(new Error('timeout waiting for message; got ' + JSON.stringify(conn.messages))), ms || 2000);
            conn.waiters.push((m) => { if (pred(m)) { clearTimeout(t); res2(m); return true; } return false; });
          });
        },
        waitClosed(ms) {
          return new Promise((res2, rej2) => {
            if (conn.closed) return res2();
            const t = setTimeout(() => rej2(new Error('not closed')), ms || 2000);
            socket.on('close', () => { clearTimeout(t); res2(); });
          });
        },
      };
      let buf = head && head.length ? Buffer.from(head) : Buffer.alloc(0);
      const pump = () => {
        while (buf.length >= 2) {
          const op = buf[0] & 0x0f;
          let len = buf[1] & 0x7f;
          let off = 2;
          if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
          else if (len === 127) { if (buf.length < 10) return; len = buf.readUInt32BE(6); off = 10; }
          if (buf.length < off + len) return;
          const payload = buf.subarray(off, off + len);
          buf = buf.subarray(off + len);
          let msg = null;
          if (op === 0x1) msg = { text: JSON.parse(payload.toString('utf8')) };
          else if (op === 0x2) msg = { binary: Buffer.from(payload) };
          else if (op === 0x8) msg = { close: payload.length >= 2 ? payload.readUInt16BE(0) : 0 };
          if (msg) {
            conn.messages.push(msg);
            conn.waiters = conn.waiters.filter((w) => !w(msg));
          }
        }
      };
      socket.on('data', (d) => { buf = Buffer.concat([buf, d]); pump(); });
      socket.on('close', () => { conn.closed = true; });
      socket.on('error', () => {});
      pump();
      resolve(conn);
    });
    req.on('error', () => resolve({ status: 0, messages: [] }));
    req.end();
  });
}

const room = () => crypto.randomBytes(32).toString('base64url');
const isType = (t) => (m) => m.text && m.text.type === t;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function failOnce(port, host, roomToken, ip) {
  const client = await connect(port, 'client', roomToken, ip ? { 'X-Forwarded-For': ip } : undefined);
  assert.strictEqual(client.status, 101);
  await client.next(isType('peer_joined'));
  await host.next(isType('peer_joined'));
  host.messages.length = 0;
  host.sendText({ type: 'auth_failed' });
  await client.next(isType('peer_left'));
  await client.waitClosed();
  await host.next(isType('peer_left'));
  host.messages.length = 0;
}

test('room locks out clients after repeated wrong PINs, with escalating lockout', async (t) => {
  const { port, child } = await startRelay({ AUTH_ROOM_FREE_FAILS: '2', AUTH_IP_FREE_FAILS: '100', AUTH_LOCK_BASE_MS: '1000' });
  t.after(() => child.kill());
  const r = room();
  const host = await connect(port, 'host', r);
  await host.next(isType('registered'));
  host.messages.length = 0;

  await failOnce(port, host, r);
  // One failure is free: next client still gets through.
  await failOnce(port, host, r);

  // Second failure triggers a 1 s lockout: client is told auth_locked and disconnected, host never sees it.
  const locked = await connect(port, 'client', r);
  assert.strictEqual(locked.status, 101);
  const msg = await locked.next(isType('auth_locked'));
  assert.ok(msg.text.retryAfter >= 1 && msg.text.retryAfter <= 1);
  await locked.waitClosed();
  assert.ok(!host.messages.some(isType('peer_joined')), 'locked client must not reach the host');

  // After the lockout expires one more failure doubles it to 2 s.
  await sleep(1100);
  await failOnce(port, host, r);
  const locked2 = await connect(port, 'client', r);
  const msg2 = await locked2.next(isType('auth_locked'));
  assert.strictEqual(msg2.text.retryAfter, 2);
  host.close();
});

test('auth_ok resets the room failure count', async (t) => {
  const { port, child } = await startRelay({ AUTH_ROOM_FREE_FAILS: '2', AUTH_IP_FREE_FAILS: '100', AUTH_LOCK_BASE_MS: '5000' });
  t.after(() => child.kill());
  const r = room();
  const host = await connect(port, 'host', r);
  await host.next(isType('registered'));
  host.messages.length = 0;

  await failOnce(port, host, r);

  const good = await connect(port, 'client', r);
  await good.next(isType('peer_joined'));
  host.sendText({ type: 'auth_ok' });
  // Relay keeps forwarding for an authenticated client.
  await sleep(50);
  good.sendBinary(Buffer.from([1, 2, 3]));
  const fwd = await host.next((m) => m.binary);
  assert.deepStrictEqual([...fwd.binary], [1, 2, 3]);
  good.close();
  await host.next(isType('peer_left'));
  host.messages.length = 0;

  // Counter was reset, so another single failure does not lock the room.
  await failOnce(port, host, r);
  const again = await connect(port, 'client', r);
  await again.next(isType('peer_joined'));
  again.close();
  host.close();
});

test('per-IP limit locks one client IP across rooms without affecting others', async (t) => {
  const { port, child } = await startRelay({
    AUTH_ROOM_FREE_FAILS: '100', AUTH_IP_FREE_FAILS: '2', AUTH_LOCK_BASE_MS: '5000', TRUST_PROXY: '1',
  });
  t.after(() => child.kill());
  const r1 = room();
  const r2 = room();
  const h1 = await connect(port, 'host', r1);
  const h2 = await connect(port, 'host', r2);
  await h1.next(isType('registered'));
  await h2.next(isType('registered'));
  h1.messages.length = 0;
  h2.messages.length = 0;

  await failOnce(port, h1, r1, '198.51.100.7');
  await failOnce(port, h2, r2, '198.51.100.7');

  const blocked = await connect(port, 'client', r1, { 'X-Forwarded-For': '198.51.100.7' });
  await blocked.next(isType('auth_locked'));

  // Spoofed leftmost entry doesn't help: the trusted proxy's (rightmost) entry is used.
  const spoofed = await connect(port, 'client', r1, { 'X-Forwarded-For': '203.0.113.1, 198.51.100.7' });
  await spoofed.next(isType('auth_locked'));

  const other = await connect(port, 'client', r1, { 'X-Forwarded-For': '192.0.2.44' });
  await other.next(isType('peer_joined'));
  other.close();
  h1.close();
  h2.close();
});

test('auth_failed is only counted once per client connection', async (t) => {
  const { port, child } = await startRelay({ AUTH_ROOM_FREE_FAILS: '2', AUTH_IP_FREE_FAILS: '100', AUTH_LOCK_BASE_MS: '5000' });
  t.after(() => child.kill());
  const r = room();
  const host = await connect(port, 'host', r);
  await host.next(isType('registered'));
  host.messages.length = 0;

  const client = await connect(port, 'client', r);
  await client.next(isType('peer_joined'));
  host.sendText({ type: 'auth_failed' });
  host.sendText({ type: 'auth_failed' });
  await client.waitClosed();
  await sleep(50);

  const next = await connect(port, 'client', r);
  await next.next(isType('peer_joined'));
  next.close();
  host.close();
});

test('client join rate limit per IP', async (t) => {
  const { port, child } = await startRelay({ CLIENT_JOINS_PER_MIN: '3' });
  t.after(() => child.kill());
  const r = room();
  const statuses = [];
  for (let i = 0; i < 4; i++) {
    const c = await connect(port, 'client', r);
    statuses.push(c.status);
    if (c.close) c.close();
  }
  // No host online -> 404 for the allowed attempts, then 429.
  assert.deepStrictEqual(statuses, [404, 404, 404, 429]);
});

test('serves the browser viewer at /web/ with a strict content security policy', async (t) => {
  const { port, child } = await startRelay({});
  t.after(() => child.kill());
  const page = await fetch(`http://127.0.0.1:${port}/web/`);
  assert.strictEqual(page.status, 200);
  assert.match(page.headers.get('content-security-policy') || '', /default-src 'none'/);
  assert.strictEqual(page.headers.get('x-frame-options'), 'DENY');
  assert.match(await page.text(), /OneLink Web Viewer/);
  const js = await fetch(`http://127.0.0.1:${port}/web/onelink-core.js`);
  assert.strictEqual(js.status, 200);
  assert.match(js.headers.get('content-type') || '', /javascript/);
  const redirect = await fetch(`http://127.0.0.1:${port}/web`, { redirect: 'manual' });
  assert.strictEqual(redirect.status, 301);
  const other = await fetch(`http://127.0.0.1:${port}/web/../server.js`);
  assert.strictEqual(other.status, 404);
});

test('command line flags configure the relay (used by the standalone OneLinkRelay binary)', async (t) => {
  const port = 20000 + Math.floor(Math.random() * 20000);
  const env = Object.assign({}, process.env);
  delete env.PORT;
  delete env.RELAY_SECRET;
  const child = spawn(process.execPath, [SERVER_JS, '--port', String(port), '--host=127.0.0.1', '--secret', 'flag-secret'], {
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  t.after(() => child.kill());
  let out = '';
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('relay did not start: ' + out)), 5000);
    child.stdout.on('data', (d) => {
      out += d;
      if (out.includes('Relay secret:')) { clearTimeout(timer); resolve(); }
    });
  });
  assert.match(out, new RegExp(`listening on http://127\\.0\\.0\\.1:${port}`));
  assert.match(out, /Relay secret: on/);
  const room = crypto.randomBytes(32).toString('hex');
  const denied = await connect(port, 'host', room, {});
  assert.strictEqual(denied.status, 401);
  const host = await connect(port, 'host', room, { 'X-Relay-Secret': 'flag-secret' });
  assert.strictEqual(host.status, 101);
  host.close();
});

test('rejects unknown command line flags', async () => {
  const child = spawn(process.execPath, [SERVER_JS, '--not-a-setting', '1'], { stdio: ['ignore', 'pipe', 'pipe'] });
  const code = await new Promise((resolve) => child.on('exit', resolve));
  assert.strictEqual(code, 2);
});
