/*
 * OneLink browser viewer: protocol core (no DOM). Same wire format as src/Spake2.cs and src/RemoteProtocol.cs:
 * SPAKE2-P256 handshake keyed with the PIN or unattended password, then AES-256-CBC + HMAC-SHA256 packets
 * with strict sequence numbers. Uses WebCrypto for SHA-256, HMAC, PBKDF2, HKDF and AES, and BigInt for P-256.
 * Works in browsers and in Node 20+ (for tests).
 */
(function (root) {
  'use strict';
  const subtle = (root.crypto || require('crypto').webcrypto).subtle;
  const getRandom = (n) => (root.crypto || require('crypto').webcrypto).getRandomValues(new Uint8Array(n));
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  // ---------- P-256 ----------
  const P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFFn;
  const N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551n;
  const B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604Bn;
  const mod = (a, m = P) => { const r = a % m; return r < 0n ? r + m : r; };
  const modPow = (b, e, m) => { let r = 1n; b = mod(b, m); while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; } return r; };
  const inv = (a) => modPow(a, P - 2n, P);
  const INF = { x: 1n, y: 1n, z: 0n };
  const G = { x: 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296n, y: 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5n, z: 1n };

  function dbl(p) {
    if (p.z === 0n || p.y === 0n) return INF;
    const delta = mod(p.z * p.z), gamma = mod(p.y * p.y), beta = mod(p.x * gamma);
    const alpha = mod(3n * (p.x - delta) * (p.x + delta));
    const x3 = mod(alpha * alpha - 8n * beta);
    const z3 = mod((p.y + p.z) * (p.y + p.z) - gamma - delta);
    const y3 = mod(alpha * (4n * beta - x3) - 8n * gamma * gamma);
    return { x: x3, y: y3, z: z3 };
  }
  function add(p, q) {
    if (p.z === 0n) return q;
    if (q.z === 0n) return p;
    const z1z1 = mod(p.z * p.z), z2z2 = mod(q.z * q.z);
    const u1 = mod(p.x * z2z2), u2 = mod(q.x * z1z1);
    const s1 = mod(p.y * q.z * z2z2), s2 = mod(q.y * p.z * z1z1);
    if (u1 === u2) return s1 === s2 ? dbl(p) : INF;
    const h = mod(u2 - u1), r = mod(s2 - s1), h2 = mod(h * h), h3 = mod(h * h2), u1h2 = mod(u1 * h2);
    const x3 = mod(r * r - h3 - 2n * u1h2);
    const y3 = mod(r * (u1h2 - x3) - s1 * h3);
    return { x: x3, y: y3, z: mod(h * p.z * q.z) };
  }
  function mul(p, k) {
    k = mod(k, N);
    let r0 = INF, r1 = p;
    for (let i = 255; i >= 0; i--) {
      if ((k >> BigInt(i)) & 1n) { r0 = add(r0, r1); r1 = dbl(r1); }
      else { r1 = add(r0, r1); r0 = dbl(r0); }
    }
    return r0;
  }
  const neg = (p) => p.z === 0n ? p : { x: p.x, y: mod(P - p.y), z: p.z };
  function affine(p) {
    const zi = inv(p.z), zi2 = mod(zi * zi);
    return { x: mod(p.x * zi2), y: mod(p.y * zi2 * zi) };
  }
  const toBytes32 = (v) => { const b = new Uint8Array(32); for (let i = 31; i >= 0; i--) { b[i] = Number(v & 0xFFn); v >>= 8n; } return b; };
  const fromBytes = (b) => { let v = 0n; for (const x of b) v = (v << 8n) | BigInt(x); return v; };
  function encodePoint(p) {
    const a = affine(p), o = new Uint8Array(65);
    o[0] = 4; o.set(toBytes32(a.x), 1); o.set(toBytes32(a.y), 33);
    return o;
  }
  function decodePoint(d) {
    if (d.length === 65 && d[0] === 4) {
      const x = fromBytes(d.subarray(1, 33)), y = fromBytes(d.subarray(33, 65));
      if (x >= P || y >= P || mod(y * y) !== mod(x * x * x - 3n * x + B)) return null;
      return { x, y, z: 1n };
    }
    if (d.length === 33 && (d[0] === 2 || d[0] === 3)) {
      const x = fromBytes(d.subarray(1)); if (x >= P) return null;
      const rhs = mod(x * x * x - 3n * x + B);
      let y = modPow(rhs, (P + 1n) / 4n, P);
      if (mod(y * y) !== rhs) return null;
      if (((y & 1n) === 1n) !== (d[0] === 3)) y = P - y;
      return { x, y, z: 1n };
    }
    return null;
  }
  const hex = (s) => Uint8Array.from(s.match(/../g).map((h) => parseInt(h, 16)));
  const M = decodePoint(hex('02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f'));
  const NP = decodePoint(hex('03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49'));

  // ---------- hashing helpers ----------
  const concat = (...parts) => { let n = 0; for (const p of parts) n += p.length; const o = new Uint8Array(n); let off = 0; for (const p of parts) { o.set(p, off); off += p.length; } return o; };
  const sha256 = async (d) => new Uint8Array(await subtle.digest('SHA-256', d));
  async function hmac(key, data) {
    const k = await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return new Uint8Array(await subtle.sign('HMAC', k, data));
  }
  async function hkdf(ikm, salt, info, len) {
    const k = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: salt && salt.length ? salt : new Uint8Array(32), info }, k, len * 8));
  }
  async function pbkdf2(pw, salt, iterations, len) {
    const k = await subtle.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
    return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, k, len * 8));
  }
  function ctEqual(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }

  // ---------- credentials ----------
  const digits = (s) => String(s || '').replace(/\D/g, '');
  /** Digits-only = session PIN, anything else = unattended password (same rule as RemoteProtocol.ClassifyCredential). */
  function isPin(credential) { return /^[\d -]*$/.test(String(credential || '').trim()); }
  async function deriveScalar(partnerId, credential) {
    const id = digits(partnerId);
    if (id.length !== 9) throw new Error('Partner ID must be 9 digits.');
    const pw = isPin(credential) ? digits(credential) : 'unattended-password:' + credential;
    const dk = await pbkdf2(enc.encode(pw), enc.encode('OneLink-SPAKE2-P256-v1|' + id), 20000, 40);
    return mod(fromBytes(dk), N);
  }
  async function roomToken(partnerId) {
    const h = await sha256(enc.encode('onelink-tv-room-v1:' + digits(partnerId)));
    let s = ''; for (const b of h) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  // ---------- handshake (viewer = SPAKE2 party A) ----------
  const MAGIC = [0x4F, 0x4C, 0x48, 0x53], VERSION = 2;
  const HS = { ViewerShare: 1, HostShare: 2, ViewerConfirm: 3, HostConfirm: 4, ViewerSharePassword: 5, Error: 0x7F };
  const HS_ERRORS = { 1: 'WrongPin', 2: 'LockedOut', 3: 'Protocol', 4: 'CredentialNotAvailable' };
  const hsFrame = (type, body) => concat(Uint8Array.from([...MAGIC, VERSION, type]), body);
  function hasMagic(f) { return f.length >= 6 && f[0] === MAGIC[0] && f[1] === MAGIC[1] && f[2] === MAGIC[2] && f[3] === MAGIC[3]; }
  function lv(d) { const o = new Uint8Array(8 + d.length); let n = d.length; for (let i = 0; i < 8; i++) { o[i] = n & 0xFF; n = Math.floor(n / 256); } o.set(d, 8); return o; }

  class ViewerHandshake {
    static async create(partnerId, credential, ephemeral) {
      const h = new ViewerHandshake();
      h.id = digits(partnerId);
      h.password = !isPin(credential);
      h.w = await deriveScalar(partnerId, credential);
      h.x = ephemeral || mod(fromBytes(getRandom(40)), N - 1n) + 1n;
      h.share = encodePoint(add(mul(G, h.x), mul(M, h.w)));
      return h;
    }
    firstMessage() { return hsFrame(this.password ? HS.ViewerSharePassword : HS.ViewerShare, this.share); }
    /** Returns {reply} for HostShare, {cipher} for HostConfirm, or {error, retryAfter}. Throws on a bad frame. */
    async handle(frame) {
      if (!hasMagic(frame)) return { skip: true };
      if (frame[4] !== VERSION) throw new Error('The partner PC runs an incompatible OneLink version.');
      const type = frame[5], body = frame.subarray(6);
      if (type === HS.Error) {
        const retry = body.length >= 5 ? ((body[1] << 24) | (body[2] << 16) | (body[3] << 8) | body[4]) >>> 0 : 0;
        return { error: HS_ERRORS[body[0]] || 'Protocol', retryAfter: retry };
      }
      if (type === HS.HostShare && !this.ke) {
        const peer = decodePoint(body);
        if (!peer || body.length !== 65) throw new Error('Bad handshake from the partner PC.');
        const k = mul(add(peer, neg(mul(NP, this.w))), this.x);
        if (k.z === 0n) throw new Error('Bad handshake from the partner PC.');
        this.transcript = concat(lv(enc.encode('onelink-viewer')), lv(enc.encode('onelink-host:' + this.id)),
          lv(this.share), lv(body), lv(encodePoint(k)), lv(toBytes32(this.w)));
        const h = await sha256(this.transcript);
        this.ke = h.slice(0, 16);
        const kc = await hkdf(h.slice(16, 32), null, enc.encode('ConfirmationKeys'), 32);
        this.kcA = kc.slice(0, 16); this.kcB = kc.slice(16, 32);
        return { reply: hsFrame(HS.ViewerConfirm, await hmac(this.kcA, this.transcript)) };
      }
      if (type === HS.HostConfirm && this.ke) {
        const expected = await hmac(this.kcB, this.transcript);
        if (!ctEqual(expected, body)) throw new Error('Could not verify the partner PC. The connection may have been tampered with.');
        return { cipher: await SessionCipher.create(this.ke, await sha256(this.transcript)) };
      }
      throw new Error('Unexpected handshake message from the partner PC.');
    }
  }

  // ---------- packets ----------
  class SessionCipher {
    static async create(ke, th) {
      const okm = await hkdf(ke, th, enc.encode('OneLink-E2E-v2 session keys'), 128);
      const c = new SessionCipher();
      c.sendEnc = await subtle.importKey('raw', okm.slice(0, 32), 'AES-CBC', false, ['encrypt']);
      c.sendMac = await subtle.importKey('raw', okm.slice(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      c.recvEnc = await subtle.importKey('raw', okm.slice(64, 96), 'AES-CBC', false, ['decrypt']);
      c.recvMac = await subtle.importKey('raw', okm.slice(96, 128), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
      c.sendSeq = 0n; c.recvSeq = 0n;
      c.sendChain = Promise.resolve();
      return c;
    }
    /** Encrypts in call order (sequence numbers must hit the wire in order). */
    encrypt(type, payload) {
      const seq = this.sendSeq++;
      const job = this.sendChain.then(async () => {
        const plain = concat(Uint8Array.of(type), payload || new Uint8Array(0));
        const iv = getRandom(16);
        const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-CBC', iv }, this.sendEnc, plain));
        const head = new Uint8Array(8); let s = seq; for (let i = 7; i >= 0; i--) { head[i] = Number(s & 0xFFn); s >>= 8n; }
        const body = concat(head, iv, ct);
        return concat(body, new Uint8Array(await subtle.sign('HMAC', this.sendMac, body)));
      });
      this.sendChain = job.catch(() => {});
      return job;
    }
    /** Returns {type, payload} or null (tampered, replayed or out of order). Call in arrival order. */
    async decrypt(frame) {
      if (frame.length < 8 + 16 + 16 + 32 || (frame.length - 56) % 16 !== 0) return null;
      const macAt = frame.length - 32;
      if (!await subtle.verify('HMAC', this.recvMac, frame.subarray(macAt), frame.subarray(0, macAt))) return null;
      const seq = fromBytes(frame.subarray(0, 8));
      if (seq !== this.recvSeq) return null;
      this.recvSeq++;
      try {
        const plain = new Uint8Array(await subtle.decrypt({ name: 'AES-CBC', iv: frame.subarray(8, 24) }, this.recvEnc, frame.subarray(24, macAt)));
        if (plain.length < 1) return null;
        return { type: plain[0], payload: plain.subarray(1) };
      } catch (_) { return null; }
    }
  }

  const T = { AuthHello: 1, AuthResult: 2, ScreenFrame: 3, MouseEvent: 4, KeyEvent: 5, ControlCommand: 6, Disconnect: 7, ClipboardText: 8, FileOffer: 9, FileChunk: 10, FileComplete: 11, FileCancel: 12,
    ScreenUpdate: 13, MonitorList: 14, ChatMessage: 32, HostNotice: 33, TotpRequired: 34, TotpCode: 35, SystemInfo: 37 };
  const CMD = { RequestKeyframe: 1, WinKey: 5, EnableRegionUpdates: 0x10, SelectMonitor: 0x11, SecureAttention: 0x12,
    RestartHost: 0x20, PrivacyOn: 0x21, PrivacyOff: 0x22, RequestSystemInfo: 0x25, RestartHostSafeMode: 0x29 };
  const MOUSE = { Move: 0, LeftDown: 1, LeftUp: 2, RightDown: 3, RightUp: 4, MiddleDown: 5, MiddleUp: 6, Wheel: 7 };

  const dv = (u8) => new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  function encodeMouse(action, nx, ny, wheel) {
    const b = new Uint8Array(9), v = dv(b);
    b[0] = action; v.setUint16(1, nx, true); v.setUint16(3, ny, true); v.setInt32(5, wheel | 0, true);
    return b;
  }
  const encodeKey = (up, vk) => Uint8Array.of(up ? 1 : 0, vk & 0xFF, (vk >> 8) & 0xFF);

  function decodeScreenUpdate(p) {
    if (p.length < 25 || p[0] !== 1) return null;
    const v = dv(p);
    const u = { monitor: p[1], keyframe: !!(p[2] & 1), cursorVisible: !!(p[2] & 2), sourceWidth: v.getInt32(3, true), sourceHeight: v.getInt32(7, true),
      canvasWidth: v.getInt32(11, true), canvasHeight: v.getInt32(15, true), cursorX: v.getUint16(19, true), cursorY: v.getUint16(21, true), regions: [] };
    const count = v.getUint16(23, true);
    if (u.canvasWidth <= 0 || u.canvasHeight <= 0 || u.canvasWidth > 16384 || u.canvasHeight > 16384) return null;
    let off = 25;
    for (let i = 0; i < count; i++) {
      if (off + 12 > p.length) return null;
      const r = { x: v.getUint16(off, true), y: v.getUint16(off + 2, true), w: v.getUint16(off + 4, true), h: v.getUint16(off + 6, true) };
      const len = v.getInt32(off + 8, true);
      off += 12;
      if (len < 0 || off + len > p.length || r.x + r.w > u.canvasWidth || r.y + r.h > u.canvasHeight) return null;
      r.jpeg = p.subarray(off, off + len);
      off += len;
      u.regions.push(r);
    }
    return u;
  }
  function decodeScreenFrame(p) {
    if (p.length < 10) return null;
    const v = dv(p);
    return { width: v.getInt32(0, true), height: v.getInt32(4, true), jpeg: p.subarray(8) };
  }
  function decodeMonitorList(p) {
    if (p.length < 2) return null;
    const count = p[0], active = p[1], list = [];
    let off = 2;
    for (let i = 0; i < count; i++) {
      if (off + 18 > p.length) return null;
      const v = dv(p.subarray(off));
      const m = { index: i, left: v.getInt32(0, true), top: v.getInt32(4, true), width: v.getInt32(8, true), height: v.getInt32(12, true), primary: p[off + 16] === 1 };
      const nameLen = p[off + 17];
      off += 18;
      if (off + nameLen > p.length) return null;
      m.name = dec.decode(p.subarray(off, off + nameLen));
      off += nameLen;
      list.push(m);
    }
    return { monitors: list, active };
  }

  // ---------- file transfer (src/RemoteTransfer.cs, little-endian) ----------
  const FILE_CHUNK = 64 * 1024;
  function encodeFileOffer(id, size, name) {
    const n = enc.encode(name).subarray(0, 1024), b = new Uint8Array(12 + n.length), v = dv(b);
    v.setUint32(0, id, true); v.setBigInt64(4, BigInt(size), true); b.set(n, 12);
    return b;
  }
  function encodeFileChunk(id, offset, data) {
    const b = new Uint8Array(12 + data.length), v = dv(b);
    v.setUint32(0, id, true); v.setBigInt64(4, BigInt(offset), true); b.set(data, 12);
    return b;
  }
  function encodeFileComplete(id, sha) { const b = new Uint8Array(36); dv(b).setUint32(0, id, true); b.set(sha, 4); return b; }
  function encodeFileCancel(id, byReceiver, reason) {
    const r = enc.encode(reason || '').subarray(0, 512), b = new Uint8Array(5 + r.length);
    dv(b).setUint32(0, id, true); b[4] = byReceiver ? 1 : 0; b.set(r, 5);
    return b;
  }
  function decodeFile(type, p) {
    if (p.length < 4) return null;
    const v = dv(p), id = v.getUint32(0, true);
    if (type === T.FileOffer) {
      if (p.length < 13) return null;
      const size = Number(v.getBigInt64(4, true));
      return size >= 0 ? { id, size, name: dec.decode(p.subarray(12)) } : null;
    }
    if (type === T.FileChunk) return p.length >= 12 ? { id, offset: Number(v.getBigInt64(4, true)), data: p.subarray(12) } : null;
    if (type === T.FileComplete) return p.length === 36 ? { id, sha256: p.slice(4) } : null;
    if (type === T.FileCancel) return p.length >= 5 ? { id, byReceiver: p[4] === 1, reason: dec.decode(p.subarray(5)) } : null;
    return null;
  }
  /** Keeps a received file name safe to save: no folders, no reserved characters. */
  function safeFileName(name) {
    let n = String(name || '').split(/[\\/]/).pop().replace(/[<>:"|?*\u0000-\u001F]/g, '_').trim().replace(/^\.+/, '');
    return n.slice(0, 200) || 'file';
  }

  /** Browser KeyboardEvent.code -> Windows virtual-key code. */
  const VK = { Backspace: 8, Tab: 9, Enter: 13, NumpadEnter: 13, ShiftLeft: 0xA0, ShiftRight: 0xA1, ControlLeft: 0xA2, ControlRight: 0xA3, AltLeft: 0xA4, AltRight: 0xA5,
    Pause: 0x13, CapsLock: 0x14, Escape: 0x1B, Space: 0x20, PageUp: 0x21, PageDown: 0x22, End: 0x23, Home: 0x24, ArrowLeft: 0x25, ArrowUp: 0x26, ArrowRight: 0x27, ArrowDown: 0x28,
    PrintScreen: 0x2C, Insert: 0x2D, Delete: 0x2E, MetaLeft: 0x5B, MetaRight: 0x5C, ContextMenu: 0x5D, NumpadMultiply: 0x6A, NumpadAdd: 0x6B, NumpadSubtract: 0x6D,
    NumpadDecimal: 0x6E, NumpadDivide: 0x6F, NumLock: 0x90, ScrollLock: 0x91, Semicolon: 0xBA, Equal: 0xBB, Comma: 0xBC, Minus: 0xBD, Period: 0xBE, Slash: 0xBF,
    Backquote: 0xC0, BracketLeft: 0xDB, Backslash: 0xDC, BracketRight: 0xDD, Quote: 0xDE, IntlBackslash: 0xE2 };
  function vkFromCode(code) {
    if (VK[code]) return VK[code];
    let m;
    if ((m = /^Key([A-Z])$/.exec(code))) return m[1].charCodeAt(0);
    if ((m = /^Digit(\d)$/.exec(code))) return 0x30 + +m[1];
    if ((m = /^Numpad(\d)$/.exec(code))) return 0x60 + +m[1];
    if ((m = /^F(\d{1,2})$/.exec(code)) && +m[1] >= 1 && +m[1] <= 24) return 0x6F + +m[1];
    return 0;
  }

  const api = { ViewerHandshake, SessionCipher, roomToken, deriveScalar, isPin, digits, hasMagic, encodeMouse, encodeKey, decodeScreenUpdate,
    decodeScreenFrame, decodeMonitorList, vkFromCode, encodeFileOffer, encodeFileChunk, encodeFileComplete, encodeFileCancel, decodeFile, safeFileName, FILE_CHUNK, sha256, T, CMD, MOUSE, utf8: (s) => enc.encode(s), text: (b) => dec.decode(b),
    _p256: { G, M, NP, mul, add, encodePoint, decodePoint, N } };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.OneLinkCore = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
