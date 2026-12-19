'use strict';
// Checks the browser viewer's protocol code (web/onelink-core.js) against the real C# host.
// Needs ONELINK_TEST_HOST = command line that runs tests/WebViewerHost (built by run-tests.ps1); skipped otherwise.
const test = require('node:test');
const assert = require('node:assert');
const { spawn } = require('node:child_process');
const path = require('node:path');
const core = require('../web/onelink-core.js');

const HOST_CMD = process.env.ONELINK_TEST_HOST;
let RELAY = process.env.ONELINK_TEST_RELAY || '';
const SECRET = '';
let relayLog = ''; // the test relay's output, shown when a connection fails

/** Opens the same room URL with a plain HTTP upgrade to learn the status the relay answers with right now. */
function probeUpgrade(url) {
  return new Promise((resolve) => {
    const u = new URL(url.replace(/^ws/, 'http'));
    const req = require('node:http').request({ host: u.hostname, port: u.port, path: u.pathname + u.search, headers: {
      Connection: 'Upgrade', Upgrade: 'websocket', 'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==' } });
    req.on('upgrade', (res, socket) => { socket.destroy(); resolve('101 (accepted on retry)'); });
    req.on('response', (res) => { resolve(res.statusCode + ' ' + res.statusMessage); res.resume(); });
    req.on('error', (e) => resolve('error ' + e.code));
    req.end();
  });
}

/** Own relay without a relay secret (browsers can't send one). */
function startRelay() {
  return new Promise((resolve, reject) => {
    const port = 20000 + Math.floor(Math.random() * 20000);
    const child = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
      env: Object.assign({}, process.env, { PORT: String(port), HOST: '127.0.0.1', RELAY_SECRET: '', CLIENT_JOINS_PER_MIN: '0' }),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const timer = setTimeout(() => reject(new Error('relay did not start')), 5000);
    child.stderr.on('data', (d) => { relayLog += String(d); });
    child.stdout.on('data', (d) => { relayLog += String(d); if (String(d).includes('listening')) { clearTimeout(timer); resolve({ port, child }); } });
  });
}

test('P-256 basics match the curve', () => {
  const { G, mul, encodePoint, decodePoint, N } = core._p256;
  assert.strictEqual(mul(G, N).z, 0n, 'n*G is infinity');
  const p = mul(G, 12345n);
  assert.deepStrictEqual(Buffer.from(encodePoint(decodePoint(encodePoint(p)))), Buffer.from(encodePoint(p)));
  // RFC 9382 M point decodes
  assert.ok(core._p256.M && core._p256.NP);
});

test('credential rules and key codes', () => {
  assert.ok(core.isPin('123 456'));
  assert.ok(!core.isPin('Garden#2026'));
  assert.strictEqual(core.vkFromCode('KeyA'), 0x41);
  assert.strictEqual(core.vkFromCode('Digit7'), 0x37);
  assert.strictEqual(core.vkFromCode('F12'), 0x7B);
  assert.strictEqual(core.vkFromCode('ArrowLeft'), 0x25);
});

async function login(partnerId, credential, afterAuth, label) {
  const hs = await core.ViewerHandshake.create(partnerId, credential); // before the socket, so 'open' isn't missed
  const url = RELAY + '?role=client&room=' + encodeURIComponent(await core.roomToken(partnerId));
  const ws = new WebSocket(url);
  ws.binaryType = 'arraybuffer';
  let cipher = null;
  const events = [];
  let resolveDone;
  const done = new Promise((r) => { resolveDone = r; });
  let chain = Promise.resolve();
  ws.onmessage = (ev) => {
    chain = chain.then(async () => {
      if (typeof ev.data === 'string') { events.push({ text: ev.data }); if (ev.data.includes('peer_left')) resolveDone('peer_left'); return; }
      const f = new Uint8Array(ev.data);
      if (!cipher) {
        const r = await hs.handle(f);
        if (r.error) { resolveDone('error:' + r.error); return; }
        if (r.reply) ws.send(r.reply);
        if (r.cipher) { cipher = r.cipher; ws.send(await cipher.encrypt(core.T.AuthHello, core.utf8('WebTest'))); }
        return;
      }
      const pkt = await cipher.decrypt(f);
      if (!pkt) { resolveDone('tampered'); return; }
      events.push(pkt);
      if (pkt.type === core.T.AuthResult) {
        if (pkt.payload[0] !== 1) { resolveDone('declined'); return; }
        if (afterAuth) await afterAuth((type, payload) => cipher.encrypt(type, payload).then((f) => ws.send(f)));
        ws.send(await cipher.encrypt(core.T.ControlCommand, Uint8Array.of(0x25))); // RequestSystemInfo
      }
      if (pkt.type === core.T.SystemInfo) resolveDone('ok:' + core.text(pkt.payload));
    });
  };
  await new Promise((res, rej) => {
    ws.onopen = res;
    ws.onerror = (ev) => {
      const why = (ev && (ev.message || (ev.error && ev.error.message))) || 'no detail';
      probeUpgrade(url).then((probe) => rej(new Error((label || 'login') + ': relay connect failed (' + why + '); relay now answers: ' + probe +
        '; relay log: ' + relayLog.split('\n').filter((l) => l && !l.startsWith('OneLink needs') && !l.startsWith('Render)')).slice(-10).join(' | '))));
    };
  });
  ws.send(hs.firstMessage());
  const result = await Promise.race([done, new Promise((r) => setTimeout(() => r('timeout'), 20000))]);
  ws.close();
  return result;
}

test('browser viewer logs in to the C# host with PIN and password', { skip: !HOST_CMD }, async (t) => {
  if (!RELAY) {
    const r = await startRelay();
    t.after(() => r.child.kill());
    RELAY = 'ws://127.0.0.1:' + r.port + '/ws';
  }
  const partnerId = String(100000000 + Math.floor(Math.random() * 899999999));
  // ONELINK_TEST_HOST is the exe path, or "mono <path>" on Linux
  const parts = HOST_CMD.startsWith('mono ') ? ['mono', HOST_CMD.slice(5)] : [HOST_CMD];
  const [exe, ...pre] = parts;
  const proc = spawn(exe, [...pre, RELAY.replace(/\/ws$/, ''), SECRET || '-', partnerId, '739412', 'Garden#2026'], { stdio: ['pipe', 'pipe', 'inherit'] });
  try {
    await new Promise((res, rej) => {
      proc.stdout.on('data', (d) => { if (String(d).includes('READY')) res(); });
      proc.on('exit', (c) => rej(new Error('host exited ' + c)));
      setTimeout(() => rej(new Error('host did not start')), 20000);
    });
    const pin = await login(partnerId, '739412', null, 'PIN login');
    assert.match(pin, /^ok:.*Computer name/, 'PIN login + encrypted request/answer: ' + pin);
    const pw = await login(partnerId, 'Garden#2026', null, 'password login');
    assert.match(pw, /^ok:/, 'unattended password login: ' + pw);
    // Clipboard and a file from the browser reach the host intact
    let out = '';
    proc.stdout.on('data', (d) => { out += String(d); });
    const fileData = new Uint8Array(150000).map((_, i) => (i * 7) & 0xFF); // spans three chunks
    const sent = await login(partnerId, '739412', async (send) => {
      await send(core.T.ClipboardText, core.utf8('hei fra nettleseren \u00e6\u00f8\u00e5'));
      await send(core.T.FileOffer, core.encodeFileOffer(41, fileData.length, 'web test.bin'));
      for (let off = 0; off < fileData.length; off += core.FILE_CHUNK)
        await send(core.T.FileChunk, core.encodeFileChunk(41, off, fileData.subarray(off, off + core.FILE_CHUNK)));
      await send(core.T.FileComplete, core.encodeFileComplete(41, await core.sha256(fileData)));
    }, 'clipboard and file login');
    assert.match(sent, /^ok:/);
    for (let i = 0; i < 100 && !out.includes('FILE'); i++) await new Promise((r) => setTimeout(r, 100));
    const clip = /CLIP:(\S+)/.exec(out);
    assert.ok(clip && Buffer.from(clip[1], 'base64').toString('utf8') === 'hei fra nettleseren \u00e6\u00f8\u00e5', 'clipboard reached the host: ' + out.slice(0, 200));
    const m = /FILE:web test[^:]*\.bin:(\S+)/.exec(out);
    assert.ok(m, 'file reached the host: ' + out.slice(0, 300));
    assert.deepStrictEqual(Buffer.from(m[1], 'base64'), Buffer.from(fileData));

    const wrong = await login(partnerId, '111111');
    assert.ok(wrong === 'error:WrongPin' || wrong === 'peer_left', 'wrong PIN refused: ' + wrong);
  } finally {
    proc.stdin.end();
    proc.kill();
  }
});
