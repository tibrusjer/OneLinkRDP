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
 */

const http = require('http');
const crypto = require('crypto');
const { URL } = require('url');

const PORT = parseInt(process.env.PORT || '8080', 10);
const BIND_HOST = process.env.HOST || '0.0.0.0';
const RELAY_SECRET = (process.env.RELAY_SECRET || '').trim();
const MAX_ROOMS = parseInt(process.env.MAX_ROOMS || '50', 10);
const MAX_FRAME_BYTES = 2 * 1024 * 1024; // 2 MB per WS frame
const ROOM_REGEX = /^[A-Za-z0-9_-]{32,128}$/;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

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
    socket.on('error', () => this._cleanup());
    socket.on('close', () => this._cleanup());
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

  close(code) {
    if (this.closed) return;
    this.closed = true;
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

  _cleanup() {
    if (this.closed) return;
    this.closed = true;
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
        this.close(1002);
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
        this.close(1009);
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
        this.close(1000);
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
          this.close(1009);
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

function rejectUpgrade(socket, statusCode, message) {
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

const server = http.createServer((req, res) => {
  if (req.url === '/health' || req.url === '/') {
    const body = JSON.stringify({ ok: true, service: 'secure-rdp-relay', activeRooms: rooms.size });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(body);
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not found');
});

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
          const txt = data.toString('utf8');
          if (txt.includes('local_closed')) {
            room.client.sendText({ type: 'peer_left' });
            room.client.close(1000);
          }
        }
      };
      peer.onClose = () => {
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
        room.host._cleanup();
      } else {
        room.host.ping();
      }
    }
    if (room.client && !room.client.closed) {
      if (now - room.client.lastActivityAt > DEAD_TIMEOUT_MS) {
        room.client._cleanup();
      } else {
        room.client.ping();
      }
    }
  }
}, 25000);
keepalive.unref();

server.listen(PORT, BIND_HOST, () => {
  console.log(`Secure RDP Relay listening on http://${BIND_HOST}:${PORT} (ws path: /ws)`);
});
