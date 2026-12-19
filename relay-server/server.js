'use strict';

/**
 * Secure RDP Manager — Zero-Dependency WebSocket Relay Server
 *
 * Bridges an opt-in Host PC (outbound WSS) and an authorized Viewer PC (outbound WSS)
 * using a random 256-bit room token. Only forwards encrypted RDP/TLS bytes; never inspects
 * or stores credentials. Deploy behind HTTPS/TLS (Fly.io, Render, Railway, Caddy, Nginx).
 *
 * Environment variables:
 *   PORT           - TCP port to listen on (default: 8080)
 *   HOST           - Bind address (default: 0.0.0.0)
 *   RELAY_SECRET   - Optional shared secret required in X-Relay-Secret header
 *   MAX_ROOMS      - Maximum concurrent rooms (default: 50)
 *   TRUST_PROXY    - Number of reverse proxies in front of the relay (Caddy, Render, ...). When > 0 the
 *                    client IP is read from X-Forwarded-For, counting that many entries from the right
 *                    (default: 0 = use the socket address)
 *
 * Wrong-PIN protection (remote-control rooms). The relay never sees the PIN; the host checks it and
 * reports {"type":"auth_failed"} or {"type":"auth_ok"}. Failures are counted per room and per client IP:
 *   AUTH_ROOM_FREE_FAILS   - wrong PINs allowed per room before lockouts start (default: 5)
 *   AUTH_IP_FREE_FAILS     - wrong PINs allowed per client IP, across rooms, before lockouts start (default: 10,
 *                            0 = no per-IP tracking; use 0 when the relay cannot see real client IPs)
 *   AUTH_LOCK_BASE_MS      - first lockout; doubles with every further failure (default: 60000)
 *   AUTH_LOCK_MAX_MS       - lockout cap (default: 3600000)
 *   AUTH_FAIL_WINDOW_MS    - failures older than this are forgotten once no lockout is active (default: 3600000)
 *   CLIENT_JOINS_PER_MIN   - client connection attempts per IP per minute (default: 30, 0 = unlimited)
 *
 * Self-hosting extras:
 *   TLS_CERT_FILE / TLS_KEY_FILE - PEM certificate (full chain) and private key. When both are set the relay
 *                    serves HTTPS/WSS itself, so no reverse proxy is needed.
 *   Every variable can also be given on the command line, which is handy for the standalone
 *   OneLinkRelay.exe: --port 443 --relay-secret abc --tls-cert-file cert.pem --tls-key-file key.pem
 *   (the flag is the variable name in lower case with dashes; --secret, --cert and --key are short forms).
 *   Run with --help for the list.
 */

const http = require('http');
const https = require('https');
const crypto = require('crypto');
const { URL } = require('url');
const fs = require('fs');
const path = require('path');

const SETTINGS = [
  ['PORT', 'TCP port to listen on (default 8080)'],
  ['HOST', 'address to listen on (default 0.0.0.0 = all)'],
  ['RELAY_SECRET', 'shared secret the apps must send (enter the same one in OneLink)'],
  ['TLS_CERT_FILE', 'PEM certificate file, to serve wss:// directly'],
  ['TLS_KEY_FILE', 'PEM private key file for TLS_CERT_FILE'],
  ['MAX_ROOMS', 'maximum concurrent rooms (default 50)'],
  ['TRUST_PROXY', 'reverse proxies in front of the relay (default 0)'],
  ['AUTH_ROOM_FREE_FAILS', 'wrong PINs per Partner ID before lockouts (default 5)'],
  ['AUTH_IP_FREE_FAILS', 'wrong PINs per client IP before lockouts (default 10, 0 = off)'],
  ['AUTH_LOCK_BASE_MS', 'first lockout in ms (default 60000)'],
  ['AUTH_LOCK_MAX_MS', 'lockout cap in ms (default 3600000)'],
  ['AUTH_FAIL_WINDOW_MS', 'forget failures after this many ms (default 3600000)'],
  ['CLIENT_JOINS_PER_MIN', 'connection attempts per IP per minute (default 30, 0 = unlimited)'],
];
const SHORT_FLAGS = { secret: 'RELAY_SECRET', cert: 'TLS_CERT_FILE', key: 'TLS_KEY_FILE' };

/** Copies --some-setting value / --some-setting=value command line flags into process.env.SOME_SETTING. */
function applyCommandLine(argv) {
  const known = new Set(SETTINGS.map((s) => s[0]));
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h' || arg === '/?') {
      console.log('OneLink relay server\n\nUsage: OneLinkRelay [--setting value ...]\n');
      for (const [name, help] of SETTINGS) {
        console.log('  --' + name.toLowerCase().replace(/_/g, '-').padEnd(24) + help);
      }
      console.log('\nEach setting can also be set as an environment variable (PORT, RELAY_SECRET, ...).');
      console.log('Guide: https://github.com/tibrusjer/OneLinkRDP/blob/main/docs/self-hosting.md');
      process.exit(0);
    }
    if (!arg.startsWith('--')) {
      console.error('Unknown argument: ' + arg + ' (try --help)');
      process.exit(2);
    }
    let name = arg.slice(2);
    let value;
    const eq = name.indexOf('=');
    if (eq >= 0) {
      value = name.slice(eq + 1);
      name = name.slice(0, eq);
    } else {
      value = argv[++i];
    }
    const envName = SHORT_FLAGS[name] || name.toUpperCase().replace(/-/g, '_');
    if (!known.has(envName) || value === undefined) {
      console.error((value === undefined ? 'Missing value for ' : 'Unknown setting: ') + arg + ' (try --help)');
      process.exit(2);
    }
    process.env[envName] = value;
  }
}
applyCommandLine(process.argv.slice(2));

const PORT = parseInt(process.env.PORT || '8080', 10);
const BIND_HOST = process.env.HOST || '0.0.0.0';
const RELAY_SECRET = (process.env.RELAY_SECRET || '').trim();
const MAX_ROOMS = parseInt(process.env.MAX_ROOMS || '50', 10);
const MAX_FRAME_BYTES = 2 * 1024 * 1024; // 2 MB per WS frame
const ROOM_REGEX = /^[A-Za-z0-9_-]{32,128}$/;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const TRUST_PROXY = Math.max(0, parseInt(process.env.TRUST_PROXY || '0', 10) || 0);

function envInt(name, def) {
  const v = parseInt(process.env[name] || '', 10);
  return Number.isFinite(v) && v >= 0 ? v : def;
}

const AUTH_ROOM_FREE_FAILS = envInt('AUTH_ROOM_FREE_FAILS', 5);
const AUTH_IP_FREE_FAILS = envInt('AUTH_IP_FREE_FAILS', 10);
const AUTH_LOCK_BASE_MS = envInt('AUTH_LOCK_BASE_MS', 60000);
const AUTH_LOCK_MAX_MS = envInt('AUTH_LOCK_MAX_MS', 3600000);
const AUTH_FAIL_WINDOW_MS = envInt('AUTH_FAIL_WINDOW_MS', 3600000);
const CLIENT_JOINS_PER_MIN = envInt('CLIENT_JOINS_PER_MIN', 30);

/**
 * Counts failed PIN attempts per key and computes escalating lockouts.
 * The first `freeFails` failures are free; failure number freeFails + k locks the key for
 * baseMs * 2^k (capped). Entries expire after `windowMs` without an active lockout.
 */
class FailureTracker {
  constructor(freeFails, baseMs, maxMs, windowMs) {
    this.freeFails = Math.max(1, freeFails);
    this.baseMs = baseMs;
    this.maxMs = maxMs;
    this.windowMs = windowMs;
    this.entries = new Map(); // key -> { fails, lastFailAt, lockedUntil }
  }

  /** Remaining lockout in ms for key (0 = not locked). */
  lockRemaining(key, now) {
    const e = this.entries.get(key);
    if (!e) return 0;
    return e.lockedUntil > now ? e.lockedUntil - now : 0;
  }

  recordFailure(key, now) {
    let e = this.entries.get(key);
    if (!e || (e.lockedUntil <= now && now - e.lastFailAt > this.windowMs)) {
      e = { fails: 0, lastFailAt: now, lockedUntil: 0 };
      this.entries.set(key, e);
    }
    e.fails += 1;
    e.lastFailAt = now;
    if (e.fails >= this.freeFails) {
      const over = Math.min(e.fails - this.freeFails, 30);
      const ms = Math.min(this.baseMs * Math.pow(2, over), this.maxMs);
      e.lockedUntil = Math.max(e.lockedUntil, now + ms);
    }
    return this.lockRemaining(key, now);
  }

  reset(key) {
    this.entries.delete(key);
  }

  prune(now) {
    for (const [key, e] of this.entries) {
      if (e.lockedUntil <= now && now - e.lastFailAt > this.windowMs) this.entries.delete(key);
    }
  }
}

const roomFailures = new FailureTracker(AUTH_ROOM_FREE_FAILS, AUTH_LOCK_BASE_MS, AUTH_LOCK_MAX_MS, AUTH_FAIL_WINDOW_MS);
const ipFailures = AUTH_IP_FREE_FAILS > 0
  ? new FailureTracker(AUTH_IP_FREE_FAILS, AUTH_LOCK_BASE_MS, AUTH_LOCK_MAX_MS, AUTH_FAIL_WINDOW_MS)
  : null;
const joinBuckets = new Map(); // ip -> { windowStart, count }

function allowClientJoin(ip, now) {
  if (CLIENT_JOINS_PER_MIN <= 0) return true;
  let b = joinBuckets.get(ip);
  if (!b || now - b.windowStart >= 60000) {
    b = { windowStart: now, count: 0 };
    joinBuckets.set(ip, b);
  }
  b.count += 1;
  return b.count <= CLIENT_JOINS_PER_MIN;
}

function clientIp(req) {
  if (TRUST_PROXY > 0) {
    const xff = String(req.headers['x-forwarded-for'] || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    // Each trusted proxy appends the address it saw, so the client is TRUST_PROXY entries from the right.
    if (xff.length >= TRUST_PROXY) return xff[xff.length - TRUST_PROXY];
    if (xff.length > 0) return xff[0];
  }
  const addr = (req.socket && req.socket.remoteAddress) || 'unknown';
  return addr.startsWith('::ffff:') ? addr.slice(7) : addr;
}

function parseControl(data) {
  try {
    const obj = JSON.parse(data.toString('utf8'));
    return obj && typeof obj.type === 'string' ? obj.type : '';
  } catch (_) {
    return '';
  }
}

// roomToken -> { host: WsPeer, client: WsPeer | null, createdAt: number }
const rooms = new Map();

function constantTimeEquals(a, b) {
  const bufA = Buffer.from(a || '', 'utf8');
  const bufB = Buffer.from(b || '', 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function encodeWsFrame(opcode, payloadBuf) {
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf || '', 'utf8');
  const len = payload.length;
  let header;

  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeUInt32BE(Math.floor(len / 0x100000000), 2);
    header.writeUInt32BE(len >>> 0, 6);
  }

  return Buffer.concat([header, payload]);
}

class WsPeer {
  constructor(socket, role, roomToken) {
    this.socket = socket;
    this.role = role;
    this.roomToken = roomToken;
    this.closed = false;
    this.lastActivityAt = Date.now();
    this.buffer = Buffer.alloc(0);
    this.fragOpcode = 0;
    this.fragChunks = [];
    this.fragSize = 0;
    this.onMessage = null;
    this.onClose = null;

    socket.setNoDelay(true);
    socket.on('data', (chunk) => this._handleData(chunk));
    socket.on('error', (err) => this._cleanup('socket error ' + (err && err.code)));
    // http.Server sockets are half-open capable: treat the peer's FIN as a disconnect so the other side
    // learns about it immediately instead of after the 75 s keepalive reaper.
    socket.on('end', () => this._cleanup('peer closed the TCP connection'));
    socket.on('close', () => this._cleanup('socket closed'));
  }

  sendText(obj) {
    if (this.closed || this.socket.destroyed) return;
    const json = typeof obj === 'string' ? obj : JSON.stringify(obj);
    try {
      this.socket.write(encodeWsFrame(0x1, Buffer.from(json, 'utf8')));
    } catch (_) {
      this._cleanup();
    }
  }

  sendBinary(buf) {
    if (this.closed || this.socket.destroyed) return;
    try {
      this.socket.write(encodeWsFrame(0x2, buf));
    } catch (_) {
      this._cleanup();
    }
  }

  ping() {
    if (this.closed || this.socket.destroyed) return;
    try {
      this.socket.write(encodeWsFrame(0x9, Buffer.alloc(0)));
    } catch (_) {
      this._cleanup();
    }
  }

  close(code, reason) {
    if (this.closed) return;
    this.closed = true;
    this.closeReason = reason || ('closed with code ' + (code || 1000));
    try {
      const payload = Buffer.allocUnsafe(2);
      payload.writeUInt16BE(code || 1000, 0);
      this.socket.write(encodeWsFrame(0x8, payload));
    } catch (_) {}
    try {
      this.socket.end();
    } catch (_) {}
    if (this.onClose) {
      const fn = this.onClose;
      this.onClose = null;
      fn();
    }
  }

  _cleanup(reason) {
    if (this.closed) return;
    this.closed = true;
    this.closeReason = reason || 'send failed';
    try {
      this.socket.destroy();
    } catch (_) {}
    if (this.onClose) {
      const fn = this.onClose;
      this.onClose = null;
      fn();
    }
  }

  _handleData(chunk) {
    if (this.closed) return;
    this.lastActivityAt = Date.now();
    this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);

    while (this.buffer.length >= 2) {
      const b0 = this.buffer[0];
      const b1 = this.buffer[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (!masked) {
        // RFC 6455: all client-to-server frames must be masked
        this.close(1002, 'unmasked frame');
        return;
      }

      if (payloadLen === 126) {
        if (this.buffer.length < 4) return;
        payloadLen = this.buffer.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (this.buffer.length < 10) return;
        const hi = this.buffer.readUInt32BE(2);
        const lo = this.buffer.readUInt32BE(6);
        payloadLen = hi * 0x100000000 + lo;
        offset = 10;
      }

      if (payloadLen > MAX_FRAME_BYTES) {
        this.close(1009, 'frame of ' + payloadLen + ' bytes is too large');
        return;
      }

      const totalLen = offset + 4 + payloadLen;
      if (this.buffer.length < totalLen) return;

      const maskKey = this.buffer.subarray(offset, offset + 4);
      const maskedData = this.buffer.subarray(offset + 4, totalLen);
      const unmasked = Buffer.allocUnsafe(payloadLen);
      for (let i = 0; i < payloadLen; i++) {
        unmasked[i] = maskedData[i] ^ maskKey[i & 3];
      }

      // Release reference to old slab when fully consumed to prevent memory creep on long RDP sessions
      this.buffer = totalLen === this.buffer.length
        ? Buffer.alloc(0)
        : Buffer.from(this.buffer.subarray(totalLen));

      if (opcode === 0x8) {
        this.close(1000, 'peer sent a close frame');
        return;
      }
      if (opcode === 0x9) {
        // Ping -> Pong
        try {
          this.socket.write(encodeWsFrame(0xa, unmasked));
        } catch (_) {}
        continue;
      }
      if (opcode === 0xa) {
        continue;
      }

      if (opcode === 0x1 || opcode === 0x2) {
        if (fin) {
          if (this.onMessage) this.onMessage(opcode, unmasked);
        } else {
          this.fragOpcode = opcode;
          this.fragChunks = [unmasked];
          this.fragSize = unmasked.length;
        }
      } else if (opcode === 0x0 && this.fragOpcode !== 0) {
        this.fragSize += unmasked.length;
        if (this.fragSize > MAX_FRAME_BYTES) {
          this.close(1009, 'message of ' + this.fragSize + '+ bytes is too large');
          return;
        }
        this.fragChunks.push(unmasked);
        if (fin) {
          const full = Buffer.concat(this.fragChunks);
          const op = this.fragOpcode;
          this.fragOpcode = 0;
          this.fragChunks = [];
          this.fragSize = 0;
          if (this.onMessage) this.onMessage(op, full);
        }
      }
    }
  }
}

/** Completes the WebSocket upgrade, tells the client it is locked out, and closes. */
function acceptAndRefuseLocked(socket, wsKey, retryAfterMs) {
  const accept = crypto.createHash('sha1').update(wsKey + WS_GUID).digest('base64');
  try {
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    const retryAfter = Math.ceil(retryAfterMs / 1000);
    socket.write(encodeWsFrame(0x1, Buffer.from(JSON.stringify({ type: 'auth_locked', retryAfter }), 'utf8')));
    const payload = Buffer.allocUnsafe(2);
    payload.writeUInt16BE(1008, 0); // policy violation
    socket.write(encodeWsFrame(0x8, payload));
    socket.end();
  } catch (_) {
    try { socket.destroy(); } catch (_) {}
  }
}

function rejectUpgrade(socket, statusCode, message) {
  if (statusCode !== 404 || message !== 'Not Found') console.warn(`Refused connection: ${statusCode} ${message}`);
  try {
    socket.write(
      `HTTP/1.1 ${statusCode} ${message}\r\n` +
      'Connection: close\r\n' +
      'Content-Type: text/plain\r\n' +
      `Content-Length: ${Buffer.byteLength(message)}\r\n\r\n` +
      message
    );
  } catch (_) {}
  try {
    socket.destroy();
  } catch (_) {}
}

const WEB_FILES = {
  '/web/': { name: 'index.html', type: 'text/html; charset=utf-8' },
  '/web/index.html': { name: 'index.html', type: 'text/html; charset=utf-8' },
  '/web/onelink-core.js': { name: 'onelink-core.js', type: 'text/javascript; charset=utf-8' }
};

/** Reads a browser viewer file: bundled inside the standalone OneLinkRelay binary, or from web/ next to server.js. */
let seaModule = null;
try {
  const sea = require('node:sea');
  if (sea.isSea()) seaModule = sea;
} catch (_) {}
function readWebFile(name, cb) {
  if (seaModule) {
    try {
      cb(null, Buffer.from(seaModule.getAsset('web/' + name)));
    } catch (err) {
      cb(err);
    }
    return;
  }
  fs.readFile(path.join(__dirname, 'web', name), cb);
}

const TLS_CERT_FILE = (process.env.TLS_CERT_FILE || '').trim();
const TLS_KEY_FILE = (process.env.TLS_KEY_FILE || '').trim();
let tlsOptions = null;
if (TLS_CERT_FILE || TLS_KEY_FILE) {
  if (!TLS_CERT_FILE || !TLS_KEY_FILE) {
    console.error('Set both TLS_CERT_FILE and TLS_KEY_FILE (or --cert and --key) to serve wss:// directly.');
    process.exit(2);
  }
  try {
    tlsOptions = { cert: fs.readFileSync(TLS_CERT_FILE), key: fs.readFileSync(TLS_KEY_FILE) };
  } catch (err) {
    console.error('Could not read the TLS certificate or key: ' + err.message);
    process.exit(2);
  }
}

const handleRequest = (req, res) => {
  if (req.url === '/health' || req.url === '/') {
    const body = JSON.stringify({ ok: true, service: 'secure-rdp-relay', activeRooms: rooms.size });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(body);
    return;
  }
  const pathname = (req.url || '').split('?')[0];
  if (pathname === '/web') {
    res.writeHead(301, { Location: '/web/' });
    res.end();
    return;
  }
  const webFile = WEB_FILES[pathname];
  if (webFile && (req.method === 'GET' || req.method === 'HEAD')) {
    // Browser viewer (web/): static, and locked down so the page can only talk to this relay over WebSocket.
    readWebFile(webFile.name, (err, body) => {
      if (err) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not found');
        return;
      }
      res.writeHead(200, {
        'Content-Type': webFile.type,
        'Cache-Control': 'no-cache',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'X-Frame-Options': 'DENY',
        'Content-Security-Policy': "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
      });
      res.end(req.method === 'HEAD' ? undefined : body);
    });
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not found');
};
const server = tlsOptions ? https.createServer(tlsOptions, handleRequest) : http.createServer(handleRequest);

server.on('upgrade', (req, socket, head) => {
  try {
    const parsed = new URL(req.url, 'http://localhost');
    if (parsed.pathname !== '/ws') {
      return rejectUpgrade(socket, 404, 'Not Found');
    }

    if (RELAY_SECRET) {
      const provided = String(req.headers['x-relay-secret'] || '');
      if (!constantTimeEquals(provided, RELAY_SECRET)) {
        return rejectUpgrade(socket, 401, 'Unauthorized');
      }
    }

    const role = parsed.searchParams.get('role');
    const roomToken = parsed.searchParams.get('room') || '';
    if ((role !== 'host' && role !== 'client') || !ROOM_REGEX.test(roomToken)) {
      return rejectUpgrade(socket, 400, 'Invalid role or room token');
    }

    const ip = clientIp(req);
    const wsKey = req.headers['sec-websocket-key'];
    if (!wsKey || typeof wsKey !== 'string') {
      return rejectUpgrade(socket, 400, 'Missing Sec-WebSocket-Key');
    }

    if (role === 'host') {
      if (!rooms.has(roomToken) && rooms.size >= MAX_ROOMS) {
        return rejectUpgrade(socket, 503, 'Relay capacity reached');
      }
      if (rooms.has(roomToken)) {
        return rejectUpgrade(socket, 409, 'Room already registered');
      }
    } else {
      const now = Date.now();
      if (!allowClientJoin(ip, now)) {
        return rejectUpgrade(socket, 429, 'Too many connection attempts');
      }
      const locked = Math.max(roomFailures.lockRemaining(roomToken, now), ipFailures ? ipFailures.lockRemaining(ip, now) : 0);
      if (locked > 0) {
        return acceptAndRefuseLocked(socket, wsKey, locked);
      }
      const existing = rooms.get(roomToken);
      if (!existing || !existing.host || existing.host.closed) {
        return rejectUpgrade(socket, 404, 'Host not online for this room');
      }
      // If mstsc.exe opens a fresh stream during NLA/session handoff before the previous socket finishes closing,
      // gracefully replace the old client socket instead of rejecting with 409.
      if (existing.client && !existing.client.closed) {
        const oldClient = existing.client;
        existing.client = null;
        oldClient.onClose = null;
        oldClient.close(1000);
      }
    }

    const accept = crypto.createHash('sha1').update(wsKey + WS_GUID).digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );

    const peer = new WsPeer(socket, role, roomToken);
    peer.ip = ip;
    if (head && head.length > 0) {
      peer._handleData(head);
    }

    if (role === 'host') {
      const room = { host: peer, client: null, createdAt: Date.now() };
      rooms.set(roomToken, room);

      peer.onMessage = (opcode, data) => {
        if (opcode === 0x2 && room.client && !room.client.closed) {
          room.client.sendBinary(data);
        } else if (opcode === 0x1 && room.client && !room.client.closed) {
          const type = parseControl(data);
          const client = room.client;
          if (type === 'local_closed') {
            client.sendText({ type: 'peer_left' });
            client.close(1000);
          } else if (type === 'auth_failed') {
            // Host rejected the PIN confirmation of the current client. Count it against the room and the
            // client's IP, then drop the client. Only one verdict per client connection is honoured.
            if (!client.authVerdict) {
              client.authVerdict = 'failed';
              const now = Date.now();
              roomFailures.recordFailure(roomToken, now);
              if (ipFailures) ipFailures.recordFailure(client.ip, now);
            }
            client.sendText({ type: 'peer_left' });
            client.close(1000);
          } else if (type === 'auth_ok') {
            if (!client.authVerdict) {
              client.authVerdict = 'ok';
              roomFailures.reset(roomToken);
            }
          }
        }
      };
      peer.onClose = () => {
        console.warn(`Host left its room: ${peer.closeReason}`);
        rooms.delete(roomToken);
        if (room.client && !room.client.closed) {
          room.client.sendText({ type: 'peer_left' });
          room.client.close(1000);
        }
      };

      peer.sendText({ type: 'registered' });
    } else {
      const room = rooms.get(roomToken);
      room.client = peer;

      peer.onMessage = (opcode, data) => {
        if (opcode === 0x2 && room.host && !room.host.closed) {
          room.host.sendBinary(data);
        }
      };
      peer.onClose = () => {
        if (room.client === peer) {
          room.client = null;
          if (room.host && !room.host.closed) {
            room.host.sendText({ type: 'peer_left' });
          }
        }
      };

      room.host.sendText({ type: 'peer_joined' });
      peer.sendText({ type: 'peer_joined' });
    }
  } catch (err) {
    rejectUpgrade(socket, 500, 'Internal Server Error');
  }
});

// Keepalive pings every 25s + reap half-open dead sockets after 75s of silence
const DEAD_TIMEOUT_MS = 75000;
const keepalive = setInterval(() => {
  const now = Date.now();
  for (const [, room] of rooms) {
    if (room.host && !room.host.closed) {
      if (now - room.host.lastActivityAt > DEAD_TIMEOUT_MS) {
        room.host._cleanup('no data for 75 s');
      } else {
        room.host.ping();
      }
    }
    if (room.client && !room.client.closed) {
      if (now - room.client.lastActivityAt > DEAD_TIMEOUT_MS) {
        room.client._cleanup('no data for 75 s');
      } else {
        room.client.ping();
      }
    }
  }
}, 25000);
keepalive.unref();

const pruner = setInterval(() => {
  const now = Date.now();
  roomFailures.prune(now);
  if (ipFailures) ipFailures.prune(now);
  for (const [ip, b] of joinBuckets) {
    if (now - b.windowStart >= 60000) joinBuckets.delete(ip);
  }
}, 60000);
pruner.unref();

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') console.error(`Port ${PORT} is already in use. Pick another one with --port.`);
  else if (err.code === 'EACCES') console.error(`No permission to listen on port ${PORT}. Pick a port above 1024 with --port, or run as administrator.`);
  else console.error('Relay failed to start: ' + err.message);
  process.exit(1);
});

server.listen(PORT, BIND_HOST, () => {
  const scheme = tlsOptions ? 'https' : 'http';
  console.log(`Secure RDP Relay listening on ${scheme}://${BIND_HOST}:${PORT} (ws path: /ws)`);
  if (tlsOptions) {
    console.log(`In OneLink, enter wss://<this server's domain>${PORT === 443 ? '' : ':' + PORT} under Settings > Internet Relay Server.`);
  } else {
    console.log('OneLink needs wss:// (TLS) for relays on other machines: put HTTPS in front (Caddy, a Cloudflare Tunnel,');
    console.log('Render) or start with --cert and --key. Guide: https://github.com/tibrusjer/OneLinkRDP/blob/main/docs/self-hosting.md');
  }
  console.log(RELAY_SECRET ? 'Relay secret: on (enter the same secret in OneLink).' : 'Relay secret: off (anyone who knows the URL can use this relay).');
});
