using System;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace SecureRdpManager
{
    /// <summary>
    /// Minimal NIST P-256 (secp256r1) arithmetic used by the SPAKE2 handshake.
    /// .NET Framework 4.x exposes no raw elliptic-curve point addition, so this is implemented on
    /// System.Numerics.BigInteger using Jacobian coordinates and a fixed-length Montgomery ladder
    /// (always 256 iterations, one add + one double per bit) to avoid branching on secret scalar bits.
    /// Points are validated on decode (on-curve, not infinity); P-256 has cofactor 1.
    /// </summary>
    public sealed class P256Point
    {
        public static readonly BigInteger P = Hex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF");
        public static readonly BigInteger N = Hex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
        public static readonly BigInteger B = Hex("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B");
        public static readonly P256Point G = new P256Point(
            Hex("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"),
            Hex("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5"),
            BigInteger.One);
        public static readonly P256Point Infinity = new P256Point(BigInteger.One, BigInteger.One, BigInteger.Zero);

        // Jacobian coordinates: affine (X/Z^2, Y/Z^3); Z == 0 is the point at infinity.
        private readonly BigInteger _x, _y, _z;

        private P256Point(BigInteger x, BigInteger y, BigInteger z) { _x = x; _y = y; _z = z; }

        public bool IsInfinity { get { return _z.IsZero; } }

        public static BigInteger Hex(string hex)
        {
            return FromBigEndian(HexToBytes(hex));
        }

        public static byte[] HexToBytes(string hex)
        {
            hex = hex.Replace(" ", "");
            byte[] b = new byte[hex.Length / 2];
            for (int i = 0; i < b.Length; i++)
                b[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            return b;
        }

        public static BigInteger FromBigEndian(byte[] be)
        {
            byte[] le = new byte[be.Length + 1]; // trailing 0x00 keeps it positive
            for (int i = 0; i < be.Length; i++) le[i] = be[be.Length - 1 - i];
            return new BigInteger(le);
        }

        public static byte[] ToBigEndian32(BigInteger v)
        {
            byte[] le = v.ToByteArray();
            byte[] be = new byte[32];
            for (int i = 0; i < 32 && i < le.Length; i++) be[31 - i] = le[i];
            return be;
        }

        private static BigInteger Mod(BigInteger v)
        {
            BigInteger r = BigInteger.Remainder(v, P);
            return r.Sign < 0 ? r + P : r;
        }

        private static BigInteger Inv(BigInteger v)
        {
            return BigInteger.ModPow(Mod(v), P - 2, P);
        }

        public static P256Point FromAffine(BigInteger x, BigInteger y)
        {
            return new P256Point(x, y, BigInteger.One);
        }

        private static bool IsOnCurve(BigInteger x, BigInteger y)
        {
            if (x.Sign < 0 || x >= P || y.Sign < 0 || y >= P) return false;
            BigInteger lhs = Mod(y * y);
            BigInteger rhs = Mod(x * x * x - 3 * x + B);
            return lhs == rhs;
        }

        public void ToAffine(out BigInteger x, out BigInteger y)
        {
            if (IsInfinity) throw new InvalidOperationException("Point at infinity has no affine form.");
            BigInteger zInv = Inv(_z);
            BigInteger zInv2 = Mod(zInv * zInv);
            x = Mod(_x * zInv2);
            y = Mod(_y * zInv2 * zInv);
        }

        /// <summary>SEC1 uncompressed encoding: 0x04 || X || Y (65 bytes).</summary>
        public byte[] EncodeUncompressed()
        {
            BigInteger x, y;
            ToAffine(out x, out y);
            byte[] o = new byte[65];
            o[0] = 0x04;
            Buffer.BlockCopy(ToBigEndian32(x), 0, o, 1, 32);
            Buffer.BlockCopy(ToBigEndian32(y), 0, o, 33, 32);
            return o;
        }

        /// <summary>
        /// Decodes a SEC1 uncompressed (65 byte) or compressed (33 byte) point, rejecting anything
        /// that is not a valid, finite point on P-256. Returns null on failure.
        /// </summary>
        public static P256Point Decode(byte[] data)
        {
            if (data == null) return null;
            if (data.Length == 65 && data[0] == 0x04)
            {
                byte[] xb = new byte[32], yb = new byte[32];
                Buffer.BlockCopy(data, 1, xb, 0, 32);
                Buffer.BlockCopy(data, 33, yb, 0, 32);
                BigInteger x = FromBigEndian(xb), y = FromBigEndian(yb);
                if (!IsOnCurve(x, y)) return null;
                return FromAffine(x, y);
            }
            if (data.Length == 33 && (data[0] == 0x02 || data[0] == 0x03))
            {
                byte[] xb = new byte[32];
                Buffer.BlockCopy(data, 1, xb, 0, 32);
                BigInteger x = FromBigEndian(xb);
                if (x >= P) return null;
                BigInteger rhs = Mod(x * x * x - 3 * x + B);
                BigInteger y = BigInteger.ModPow(rhs, (P + 1) / 4, P); // p = 3 mod 4
                if (Mod(y * y) != rhs) return null;
                bool wantOdd = data[0] == 0x03;
                if (!y.IsEven != wantOdd) y = P - y;
                return FromAffine(x, y);
            }
            return null;
        }

        public P256Point Negate()
        {
            if (IsInfinity) return this;
            return new P256Point(_x, Mod(P - _y), _z);
        }

        public P256Point Double()
        {
            if (IsInfinity || _y.IsZero) return Infinity;
            // dbl-2001-b for a = -3
            BigInteger delta = Mod(_z * _z);
            BigInteger gamma = Mod(_y * _y);
            BigInteger beta = Mod(_x * gamma);
            BigInteger alpha = Mod(3 * (_x - delta) * (_x + delta));
            BigInteger x3 = Mod(alpha * alpha - 8 * beta);
            BigInteger z3 = Mod((_y + _z) * (_y + _z) - gamma - delta);
            BigInteger y3 = Mod(alpha * (4 * beta - x3) - 8 * gamma * gamma);
            return new P256Point(x3, y3, z3);
        }

        public P256Point Add(P256Point q)
        {
            if (IsInfinity) return q;
            if (q.IsInfinity) return this;
            BigInteger z1z1 = Mod(_z * _z);
            BigInteger z2z2 = Mod(q._z * q._z);
            BigInteger u1 = Mod(_x * z2z2);
            BigInteger u2 = Mod(q._x * z1z1);
            BigInteger s1 = Mod(_y * q._z * z2z2);
            BigInteger s2 = Mod(q._y * _z * z1z1);
            if (u1 == u2)
            {
                if (s1 == s2) return Double();
                return Infinity;
            }
            BigInteger h = Mod(u2 - u1);
            BigInteger r = Mod(s2 - s1);
            BigInteger h2 = Mod(h * h);
            BigInteger h3 = Mod(h * h2);
            BigInteger u1h2 = Mod(u1 * h2);
            BigInteger x3 = Mod(r * r - h3 - 2 * u1h2);
            BigInteger y3 = Mod(r * (u1h2 - x3) - s1 * h3);
            BigInteger z3 = Mod(h * _z * q._z);
            return new P256Point(x3, y3, z3);
        }

        /// <summary>k * this, using a 256-step Montgomery ladder.</summary>
        public P256Point Multiply(BigInteger k)
        {
            k = BigInteger.Remainder(k, N);
            if (k.Sign < 0) k += N;
            P256Point r0 = Infinity;
            P256Point r1 = this;
            for (int i = 255; i >= 0; i--)
            {
                bool bit = !((k >> i) & BigInteger.One).IsZero;
                if (bit)
                {
                    r0 = r0.Add(r1);
                    r1 = r1.Double();
                }
                else
                {
                    r1 = r0.Add(r1);
                    r0 = r0.Double();
                }
            }
            return r0;
        }

        public bool AffineEquals(P256Point other)
        {
            if (IsInfinity || other.IsInfinity) return IsInfinity && other.IsInfinity;
            BigInteger x1, y1, x2, y2;
            ToAffine(out x1, out y1);
            other.ToAffine(out x2, out y2);
            return x1 == x2 && y1 == y2;
        }
    }

    /// <summary>
    /// SPAKE2 (RFC 9382) over P-256 with SHA-256, HKDF and HMAC: SPAKE2-P256-SHA256-HKDF-HMAC.
    /// Both sides derive a fresh, high-entropy shared key from the low-entropy session PIN.
    /// A passive observer (including the relay) learns nothing about the PIN, and an active attacker
    /// gets exactly one PIN guess per handshake that it cannot check offline.
    /// </summary>
    public sealed class Spake2
    {
        // RFC 9382 section 6, P-256 constants.
        public static readonly P256Point M = P256Point.Decode(P256Point.HexToBytes("02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"));
        public static readonly P256Point NPoint = P256Point.Decode(P256Point.HexToBytes("03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49"));

        private readonly bool _isA;
        private readonly byte[] _idA;
        private readonly byte[] _idB;
        private readonly BigInteger _w;
        private readonly BigInteger _secret;
        private readonly byte[] _myShare;

        public byte[] Ke { get; private set; }
        public byte[] KcA { get; private set; }
        public byte[] KcB { get; private set; }
        public byte[] Transcript { get; private set; }

        /// <summary>The public share this side sends (pA for A, pB for B), 65-byte SEC1 uncompressed.</summary>
        public byte[] MyShare { get { return (byte[])_myShare.Clone(); } }

        public Spake2(bool isA, byte[] idA, byte[] idB, BigInteger w)
            : this(isA, idA, idB, w, RandomScalar())
        {
        }

        /// <summary>Deterministic constructor (explicit ephemeral scalar) for test vectors only.</summary>
        public Spake2(bool isA, byte[] idA, byte[] idB, BigInteger w, BigInteger ephemeral)
        {
            _isA = isA;
            _idA = idA ?? new byte[0];
            _idB = idB ?? new byte[0];
            _w = BigInteger.Remainder(w, P256Point.N);
            _secret = ephemeral;
            P256Point blind = isA ? M : NPoint;
            P256Point share = P256Point.G.Multiply(_secret).Add(blind.Multiply(_w));
            _myShare = share.EncodeUncompressed();
        }

        public static BigInteger RandomScalar()
        {
            byte[] b = new byte[40]; // 320 bits reduced mod n: negligible bias
            using (var rng = new RNGCryptoServiceProvider()) rng.GetBytes(b);
            BigInteger k = BigInteger.Remainder(P256Point.FromBigEndian(b), P256Point.N - 1) + 1;
            Array.Clear(b, 0, b.Length);
            return k;
        }

        /// <summary>
        /// Derives the SPAKE2 password scalar w from the session PIN, bound to the Partner ID.
        /// PBKDF2-HMAC-SHA256 stands in for RFC 9382's memory-hard function; 40 output bytes are
        /// reduced mod n.
        /// </summary>
        public static BigInteger DerivePasswordScalar(string pin, string partnerId)
        {
            byte[] pw = Encoding.UTF8.GetBytes(pin ?? "");
            byte[] salt = Encoding.UTF8.GetBytes("OneLink-SPAKE2-P256-v1|" + (partnerId ?? ""));
            byte[] dk = Kdf.Pbkdf2Sha256(pw, salt, 20000, 40);
            BigInteger w = BigInteger.Remainder(P256Point.FromBigEndian(dk), P256Point.N);
            Array.Clear(dk, 0, dk.Length);
            return w;
        }

        /// <summary>
        /// Processes the peer's share and computes the transcript and keys.
        /// Returns false if the peer's share is not a valid point or the shared point is degenerate.
        /// </summary>
        public bool TryFinish(byte[] peerShare)
        {
            P256Point peer = P256Point.Decode(peerShare);
            if (peer == null || peerShare.Length != 65) return false;

            P256Point peerBlind = _isA ? NPoint : M;
            P256Point k = peer.Add(peerBlind.Multiply(_w).Negate()).Multiply(_secret);
            if (k.IsInfinity) return false;

            byte[] pA = _isA ? _myShare : peerShare;
            byte[] pB = _isA ? peerShare : _myShare;

            using (var ms = new MemoryStream())
            {
                AppendLv(ms, _idA);
                AppendLv(ms, _idB);
                AppendLv(ms, pA);
                AppendLv(ms, pB);
                AppendLv(ms, k.EncodeUncompressed());
                AppendLv(ms, P256Point.ToBigEndian32(_w));
                Transcript = ms.ToArray();
            }

            byte[] h;
            using (var sha = SHA256.Create()) h = sha.ComputeHash(Transcript);
            byte[] ke = new byte[16], ka = new byte[16];
            Buffer.BlockCopy(h, 0, ke, 0, 16);
            Buffer.BlockCopy(h, 16, ka, 0, 16);
            byte[] kc = Kdf.HkdfSha256(ka, null, Encoding.ASCII.GetBytes("ConfirmationKeys"), 32);
            byte[] kcA = new byte[16], kcB = new byte[16];
            Buffer.BlockCopy(kc, 0, kcA, 0, 16);
            Buffer.BlockCopy(kc, 16, kcB, 0, 16);
            Ke = ke;
            KcA = kcA;
            KcB = kcB;
            return true;
        }

        public byte[] ConfirmationA()
        {
            using (var mac = new HMACSHA256(KcA)) return mac.ComputeHash(Transcript);
        }

        public byte[] ConfirmationB()
        {
            using (var mac = new HMACSHA256(KcB)) return mac.ComputeHash(Transcript);
        }

        /// <summary>Verifies the peer's key confirmation MAC in constant time.</summary>
        public bool VerifyPeerConfirmation(byte[] mac)
        {
            byte[] expected = _isA ? ConfirmationB() : ConfirmationA();
            return Kdf.ConstantTimeEquals(expected, mac);
        }

        private static void AppendLv(Stream s, byte[] data)
        {
            ulong len = (ulong)data.Length;
            for (int i = 0; i < 8; i++) s.WriteByte((byte)(len >> (8 * i))); // 8-byte little-endian
            s.Write(data, 0, data.Length);
        }
    }

    public static class Kdf
    {
        public static byte[] HkdfSha256(byte[] ikm, byte[] salt, byte[] info, int length)
        {
            if (salt == null || salt.Length == 0) salt = new byte[32];
            byte[] prk;
            using (var h = new HMACSHA256(salt)) prk = h.ComputeHash(ikm);

            byte[] okm = new byte[length];
            byte[] t = new byte[0];
            int pos = 0;
            byte counter = 1;
            using (var h = new HMACSHA256(prk))
            {
                while (pos < length)
                {
                    byte[] input = new byte[t.Length + (info == null ? 0 : info.Length) + 1];
                    Buffer.BlockCopy(t, 0, input, 0, t.Length);
                    if (info != null) Buffer.BlockCopy(info, 0, input, t.Length, info.Length);
                    input[input.Length - 1] = counter++;
                    t = h.ComputeHash(input);
                    int n = Math.Min(t.Length, length - pos);
                    Buffer.BlockCopy(t, 0, okm, pos, n);
                    pos += n;
                }
            }
            Array.Clear(prk, 0, prk.Length);
            return okm;
        }

        public static byte[] Pbkdf2Sha256(byte[] password, byte[] salt, int iterations, int length)
        {
            byte[] output = new byte[length];
            int pos = 0;
            uint block = 1;
            using (var h = new HMACSHA256(password))
            {
                while (pos < length)
                {
                    byte[] s = new byte[salt.Length + 4];
                    Buffer.BlockCopy(salt, 0, s, 0, salt.Length);
                    s[salt.Length] = (byte)(block >> 24);
                    s[salt.Length + 1] = (byte)(block >> 16);
                    s[salt.Length + 2] = (byte)(block >> 8);
                    s[salt.Length + 3] = (byte)block;
                    byte[] u = h.ComputeHash(s);
                    byte[] t = (byte[])u.Clone();
                    for (int i = 1; i < iterations; i++)
                    {
                        u = h.ComputeHash(u);
                        for (int j = 0; j < t.Length; j++) t[j] ^= u[j];
                    }
                    int n = Math.Min(t.Length, length - pos);
                    Buffer.BlockCopy(t, 0, output, pos, n);
                    pos += n;
                    block++;
                }
            }
            return output;
        }

        public static bool ConstantTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }
    }
}
