using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace SecureRdpManager
{
    public enum RemotePacketType : byte
    {
        AuthHello = 1,      // Viewer -> Host: viewer name + nonce
        AuthResult = 2,     // Host -> Viewer: 1 byte accepted (1/0) + UTF8 message
        ScreenFrame = 3,    // Host -> Viewer: int32 screenW, int32 screenH, JPEG bytes
        MouseEvent = 4,     // Viewer -> Host: byte action, ushort normX (0..65535), ushort normY, int32 wheelDelta
        KeyEvent = 5,       // Viewer -> Host: byte isUp (0=down,1=up), ushort vkCode
        ControlCommand = 6, // Viewer -> Host: byte cmd (see RemoteControlCommand)
        Disconnect = 7,     // Either side: clean session end
        ScreenUpdate = 8,   // Host -> Viewer: changed regions only (see ScreenUpdate / PacketCodec.EncodeScreenUpdate)
        MonitorList = 9     // Host -> Viewer: monitors the host can share + which one is active
    }

    /// <summary>First byte of a ControlCommand payload.</summary>
    public static class RemoteControlCommand
    {
        public const byte RequestKeyframe = 1;
        public const byte QualitySmooth = 2;
        public const byte QualityBalanced = 3;
        public const byte QualityHD = 4;
        public const byte WinKey = 5;
        /// <summary>Viewer understands ScreenUpdate/MonitorList. Hosts keep sending legacy ScreenFrame until they see this.</summary>
        public const byte EnableRegionUpdates = 0x10;
        /// <summary>[0x11, monitorIndex] switches the shared monitor.</summary>
        public const byte SelectMonitor = 0x11;
    }

    /// <summary>One changed rectangle of the viewer canvas, JPEG-encoded.</summary>
    public sealed class ScreenRegion
    {
        public int X;
        public int Y;
        public int Width;
        public int Height;
        public byte[] Jpeg;
    }

    /// <summary>
    /// Incremental screen update: only the rectangles that changed since the previous update.
    /// A keyframe tells the viewer to (re)create its canvas at CanvasWidth x CanvasHeight; its regions
    /// together cover the whole canvas. Large keyframes may be split across several packets, in which
    /// case only the first one carries IsKeyframe.
    /// </summary>
    public sealed class ScreenUpdate
    {
        public byte MonitorIndex;
        public bool IsKeyframe;
        public bool CursorVisible;
        public int SourceWidth;   // native monitor pixels
        public int SourceHeight;
        public int CanvasWidth;   // encoded (possibly downscaled) pixels
        public int CanvasHeight;
        public ushort CursorX;    // 0..65535 across the monitor
        public ushort CursorY;
        public List<ScreenRegion> Regions = new List<ScreenRegion>();
    }

    public sealed class MonitorDescriptor
    {
        public int Index;
        public int Left;
        public int Top;
        public int Width;
        public int Height;
        public bool IsPrimary;
        public string Name;

        public override string ToString()
        {
            return "Monitor " + (Index + 1) + (IsPrimary ? " (main)" : "") + " — " + Width + "x" + Height;
        }
    }

    public enum RemoteMouseAction : byte
    {
        Move = 0,
        LeftDown = 1,
        LeftUp = 2,
        RightDown = 3,
        RightUp = 4,
        MiddleDown = 5,
        MiddleUp = 6,
        Wheel = 7
    }

    /// <summary>
    /// TeamViewer-style Partner ID / Session PIN helpers and End-to-End Authenticated Encryption
    /// (PBKDF2-SHA256 -> AES-256-CBC + HMAC-SHA256 Encrypt-then-MAC) so the relay server never
    /// sees plaintext screen frames, mouse coordinates, or keystrokes.
    /// </summary>
    public static class RemoteProtocol
    {
        private static readonly Regex DigitsOnly = new Regex("[^0-9]", RegexOptions.Compiled);

        public static string GeneratePartnerId()
        {
            byte[] b = new byte[8];
            using (var rng = new RNGCryptoServiceProvider()) rng.GetBytes(b);
            ulong val = BitConverter.ToUInt64(b, 0);
            // 9-digit ID in range 100,000,000 - 999,999,999
            ulong nineDigit = 100000000UL + (val % 900000000UL);
            return FormatPartnerId(nineDigit.ToString());
        }

        public static string GenerateSessionPin()
        {
            byte[] b = new byte[4];
            using (var rng = new RNGCryptoServiceProvider()) rng.GetBytes(b);
            uint val = BitConverter.ToUInt32(b, 0);
            uint sixDigit = 100000U + (val % 900000U);
            return sixDigit.ToString();
        }

        public static string NormalizeDigits(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            return DigitsOnly.Replace(raw, "");
        }

        public static string FormatPartnerId(string raw)
        {
            string d = NormalizeDigits(raw);
            if (d.Length != 9) return raw == null ? "" : raw.Trim();
            return d.Substring(0, 3) + " " + d.Substring(3, 3) + " " + d.Substring(6, 3);
        }

        public static bool IsValidPartnerId(string raw)
        {
            return NormalizeDigits(raw).Length == 9;
        }

        public static bool IsValidPin(string raw)
        {
            string d = NormalizeDigits(raw);
            return d.Length >= 4 && d.Length <= 12;
        }

        /// <summary>
        /// Deterministically maps a 9-digit Partner ID to a 43-char URL-safe relay room token
        /// compatible with relay-server/server.js without exposing the raw Partner ID to the relay.
        /// </summary>
        public static string DeriveRelayRoomToken(string partnerId)
        {
            string clean = NormalizeDigits(partnerId);
            if (clean.Length != 9)
                throw new ArgumentException("Partner ID must be 9 digits.");

            using (var sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes("onelink-tv-room-v1:" + clean));
                return Convert.ToBase64String(hash)
                    .Replace('+', '-')
                    .Replace('/', '_')
                    .TrimEnd('=');
            }
        }

        /// <summary>
        /// Parses pasted text like "ID: 482 915 307 | PIN: 739412" or "onelink://482915307/739412"
        /// to auto-fill both Partner ID and Session PIN in 1 click.
        /// </summary>
        public static bool TryParseSharedInviteText(string text, out string partnerId, out string pin)
        {
            partnerId = null;
            pin = null;
            if (string.IsNullOrWhiteSpace(text)) return false;

            string trimmed = text.Trim();
            var uriMatch = Regex.Match(trimmed, @"onelink://([0-9\s\-]{9,15})(?:/([0-9]{4,12}))?", RegexOptions.IgnoreCase);
            if (uriMatch.Success)
            {
                string id = NormalizeDigits(uriMatch.Groups[1].Value);
                if (id.Length == 9)
                {
                    partnerId = FormatPartnerId(id);
                    if (uriMatch.Groups[2].Success) pin = uriMatch.Groups[2].Value;
                    return true;
                }
            }

            var idMatch = Regex.Match(trimmed, @"(?:ID\s*[:=]\s*)?(\d{3}[\s\-]?\d{3}[\s\-]?\d{3})", RegexOptions.IgnoreCase);
            if (idMatch.Success)
            {
                partnerId = FormatPartnerId(idMatch.Groups[1].Value);
                var pinMatch = Regex.Match(trimmed, @"(?:PIN|Pass(?:word)?)\s*[:=]\s*(\d{4,12})", RegexOptions.IgnoreCase);
                if (pinMatch.Success)
                    pin = pinMatch.Groups[1].Value;
                return true;
            }

            return false;
        }
    }

    /// <summary>
    /// End-to-End Authenticated Cipher (AES-256-CBC + HMAC-SHA256).
    /// Wire format: [16-byte IV][ciphertext][32-byte HMAC-SHA256(IV || ciphertext)]
    /// Plaintext format: [1-byte RemotePacketType][payload]
    /// </summary>
    public sealed class E2ESessionCipher : IDisposable
    {
        private readonly byte[] _encKey;
        private readonly byte[] _macKey;

        public E2ESessionCipher(string partnerId, string sessionPin)
        {
            string cleanId = RemoteProtocol.NormalizeDigits(partnerId);
            string cleanPin = RemoteProtocol.NormalizeDigits(sessionPin);
            if (cleanId.Length != 9) throw new ArgumentException("Partner ID must be 9 digits.");
            if (cleanPin.Length < 4) throw new ArgumentException("Session PIN must be at least 4 digits.");

            byte[] salt = Encoding.UTF8.GetBytes("OneLinkRemote-E2E-v1:" + cleanId);
            using (var kdf = new Rfc2898DeriveBytes(cleanPin, salt, 25000))
            {
                _encKey = kdf.GetBytes(32); // AES-256
                _macKey = kdf.GetBytes(32); // HMAC-SHA256
            }
        }

        public byte[] EncryptPacket(RemotePacketType type, byte[] payload)
        {
            int payloadLen = payload == null ? 0 : payload.Length;
            byte[] plain = new byte[1 + payloadLen];
            plain[0] = (byte)type;
            if (payloadLen > 0)
                Buffer.BlockCopy(payload, 0, plain, 1, payloadLen);

            byte[] iv = new byte[16];
            using (var rng = new RNGCryptoServiceProvider()) rng.GetBytes(iv);

            byte[] cipher;
            using (var aes = Aes.Create())
            {
                aes.KeySize = 256;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = _encKey;
                aes.IV = iv;
                using (var enc = aes.CreateEncryptor())
                {
                    cipher = enc.TransformFinalBlock(plain, 0, plain.Length);
                }
            }

            byte[] output = new byte[16 + cipher.Length + 32];
            Buffer.BlockCopy(iv, 0, output, 0, 16);
            Buffer.BlockCopy(cipher, 0, output, 16, cipher.Length);

            using (var hmac = new HMACSHA256(_macKey))
            {
                byte[] tag = hmac.ComputeHash(output, 0, 16 + cipher.Length);
                Buffer.BlockCopy(tag, 0, output, 16 + cipher.Length, 32);
            }

            return output;
        }

        public bool TryDecryptPacket(byte[] frame, out RemotePacketType type, out byte[] payload)
        {
            type = RemotePacketType.Disconnect;
            payload = null;

            if (frame == null || frame.Length < 16 + 16 + 32)
                return false;

            int macOffset = frame.Length - 32;
            using (var hmac = new HMACSHA256(_macKey))
            {
                byte[] expectedTag = hmac.ComputeHash(frame, 0, macOffset);
                if (!ConstantTimeEquals(expectedTag, 0, frame, macOffset, 32))
                    return false;
            }

            byte[] iv = new byte[16];
            Buffer.BlockCopy(frame, 0, iv, 0, 16);
            int cipherLen = macOffset - 16;

            try
            {
                byte[] plain;
                using (var aes = Aes.Create())
                {
                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;
                    aes.Key = _encKey;
                    aes.IV = iv;
                    using (var dec = aes.CreateDecryptor())
                    {
                        plain = dec.TransformFinalBlock(frame, 16, cipherLen);
                    }
                }

                if (plain.Length < 1) return false;
                type = (RemotePacketType)plain[0];
                payload = new byte[plain.Length - 1];
                if (payload.Length > 0)
                    Buffer.BlockCopy(plain, 1, payload, 0, payload.Length);
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static bool ConstantTimeEquals(byte[] a, int aOff, byte[] b, int bOff, int len)
        {
            int diff = 0;
            for (int i = 0; i < len; i++)
                diff |= a[aOff + i] ^ b[bOff + i];
            return diff == 0;
        }

        public void Dispose()
        {
            if (_encKey != null) Array.Clear(_encKey, 0, _encKey.Length);
            if (_macKey != null) Array.Clear(_macKey, 0, _macKey.Length);
        }
    }

    public static class PacketCodec
    {
        public static byte[] EncodeScreenFrame(int screenW, int screenH, byte[] jpegBytes)
        {
            byte[] buf = new byte[8 + jpegBytes.Length];
            WriteInt32(buf, 0, screenW);
            WriteInt32(buf, 4, screenH);
            Buffer.BlockCopy(jpegBytes, 0, buf, 8, jpegBytes.Length);
            return buf;
        }

        public static bool TryDecodeScreenFrame(byte[] payload, out int screenW, out int screenH, out byte[] jpegBytes)
        {
            screenW = 0; screenH = 0; jpegBytes = null;
            if (payload == null || payload.Length < 10) return false;
            screenW = ReadInt32(payload, 0);
            screenH = ReadInt32(payload, 4);
            jpegBytes = new byte[payload.Length - 8];
            Buffer.BlockCopy(payload, 8, jpegBytes, 0, jpegBytes.Length);
            return screenW > 0 && screenH > 0 && jpegBytes.Length > 2;
        }

        public static byte[] EncodeMouseEvent(RemoteMouseAction action, ushort normX, ushort normY, int wheelDelta)
        {
            byte[] buf = new byte[9];
            buf[0] = (byte)action;
            buf[1] = (byte)(normX & 0xFF);
            buf[2] = (byte)((normX >> 8) & 0xFF);
            buf[3] = (byte)(normY & 0xFF);
            buf[4] = (byte)((normY >> 8) & 0xFF);
            WriteInt32(buf, 5, wheelDelta);
            return buf;
        }

        public static bool TryDecodeMouseEvent(byte[] payload, out RemoteMouseAction action, out ushort normX, out ushort normY, out int wheelDelta)
        {
            action = RemoteMouseAction.Move; normX = 0; normY = 0; wheelDelta = 0;
            if (payload == null || payload.Length < 9) return false;
            action = (RemoteMouseAction)payload[0];
            normX = (ushort)(payload[1] | (payload[2] << 8));
            normY = (ushort)(payload[3] | (payload[4] << 8));
            wheelDelta = ReadInt32(payload, 5);
            return true;
        }

        public static byte[] EncodeKeyEvent(bool isKeyUp, ushort vkCode)
        {
            return new byte[] { (byte)(isKeyUp ? 1 : 0), (byte)(vkCode & 0xFF), (byte)((vkCode >> 8) & 0xFF) };
        }

        public static bool TryDecodeKeyEvent(byte[] payload, out bool isKeyUp, out ushort vkCode)
        {
            isKeyUp = false; vkCode = 0;
            if (payload == null || payload.Length < 3) return false;
            isKeyUp = payload[0] != 0;
            vkCode = (ushort)(payload[1] | (payload[2] << 8));
            return true;
        }

        public const byte ScreenUpdateVersion = 1;
        public const int MaxCanvasDimension = 16384;
        public const int MaxRegionsPerUpdate = 4096;
        private const int ScreenUpdateHeaderSize = 25;
        private const int ScreenRegionHeaderSize = 12;

        public static int MeasureScreenRegion(ScreenRegion r)
        {
            return ScreenRegionHeaderSize + (r.Jpeg == null ? 0 : r.Jpeg.Length);
        }

        public static byte[] EncodeScreenUpdate(ScreenUpdate u)
        {
            if (u == null) throw new ArgumentNullException("u");
            int count = u.Regions == null ? 0 : u.Regions.Count;
            if (count > MaxRegionsPerUpdate) throw new ArgumentException("Too many regions in one update.");

            int size = ScreenUpdateHeaderSize;
            for (int i = 0; i < count; i++) size += MeasureScreenRegion(u.Regions[i]);

            byte[] buf = new byte[size];
            buf[0] = ScreenUpdateVersion;
            buf[1] = u.MonitorIndex;
            buf[2] = (byte)((u.IsKeyframe ? 1 : 0) | (u.CursorVisible ? 2 : 0));
            WriteInt32(buf, 3, u.SourceWidth);
            WriteInt32(buf, 7, u.SourceHeight);
            WriteInt32(buf, 11, u.CanvasWidth);
            WriteInt32(buf, 15, u.CanvasHeight);
            WriteUInt16(buf, 19, u.CursorX);
            WriteUInt16(buf, 21, u.CursorY);
            WriteUInt16(buf, 23, (ushort)count);

            int off = ScreenUpdateHeaderSize;
            for (int i = 0; i < count; i++)
            {
                ScreenRegion r = u.Regions[i];
                byte[] jpg = r.Jpeg ?? new byte[0];
                WriteUInt16(buf, off, (ushort)r.X);
                WriteUInt16(buf, off + 2, (ushort)r.Y);
                WriteUInt16(buf, off + 4, (ushort)r.Width);
                WriteUInt16(buf, off + 6, (ushort)r.Height);
                WriteInt32(buf, off + 8, jpg.Length);
                Buffer.BlockCopy(jpg, 0, buf, off + ScreenRegionHeaderSize, jpg.Length);
                off += ScreenRegionHeaderSize + jpg.Length;
            }
            return buf;
        }

        /// <summary>Strictly validates a ScreenUpdate payload: every region must lie inside the canvas and every length inside the payload.</summary>
        public static bool TryDecodeScreenUpdate(byte[] payload, out ScreenUpdate update)
        {
            update = null;
            if (payload == null || payload.Length < ScreenUpdateHeaderSize) return false;
            if (payload[0] != ScreenUpdateVersion) return false;

            var u = new ScreenUpdate();
            u.MonitorIndex = payload[1];
            u.IsKeyframe = (payload[2] & 1) != 0;
            u.CursorVisible = (payload[2] & 2) != 0;
            u.SourceWidth = ReadInt32(payload, 3);
            u.SourceHeight = ReadInt32(payload, 7);
            u.CanvasWidth = ReadInt32(payload, 11);
            u.CanvasHeight = ReadInt32(payload, 15);
            u.CursorX = ReadUInt16(payload, 19);
            u.CursorY = ReadUInt16(payload, 21);
            int count = ReadUInt16(payload, 23);

            if (u.SourceWidth <= 0 || u.SourceHeight <= 0 || u.SourceWidth > MaxCanvasDimension || u.SourceHeight > MaxCanvasDimension) return false;
            if (u.CanvasWidth <= 0 || u.CanvasHeight <= 0 || u.CanvasWidth > MaxCanvasDimension || u.CanvasHeight > MaxCanvasDimension) return false;
            if (count > MaxRegionsPerUpdate) return false;

            int off = ScreenUpdateHeaderSize;
            for (int i = 0; i < count; i++)
            {
                if (payload.Length - off < ScreenRegionHeaderSize) return false;
                var r = new ScreenRegion();
                r.X = ReadUInt16(payload, off);
                r.Y = ReadUInt16(payload, off + 2);
                r.Width = ReadUInt16(payload, off + 4);
                r.Height = ReadUInt16(payload, off + 6);
                int len = ReadInt32(payload, off + 8);
                off += ScreenRegionHeaderSize;

                if (r.Width <= 0 || r.Height <= 0) return false;
                if (r.X + r.Width > u.CanvasWidth || r.Y + r.Height > u.CanvasHeight) return false;
                if (len <= 2 || len > payload.Length - off) return false;

                r.Jpeg = new byte[len];
                Buffer.BlockCopy(payload, off, r.Jpeg, 0, len);
                off += len;
                u.Regions.Add(r);
            }
            if (off != payload.Length) return false;

            update = u;
            return true;
        }

        public static byte[] EncodeMonitorList(IList<MonitorDescriptor> monitors, int activeIndex)
        {
            int count = monitors == null ? 0 : Math.Min(monitors.Count, 32);
            using (var ms = new MemoryStream())
            {
                ms.WriteByte((byte)count);
                ms.WriteByte((byte)Math.Max(0, Math.Min(255, activeIndex)));
                byte[] tmp = new byte[16];
                for (int i = 0; i < count; i++)
                {
                    MonitorDescriptor m = monitors[i];
                    WriteInt32(tmp, 0, m.Left);
                    WriteInt32(tmp, 4, m.Top);
                    WriteInt32(tmp, 8, m.Width);
                    WriteInt32(tmp, 12, m.Height);
                    ms.Write(tmp, 0, 16);
                    ms.WriteByte((byte)(m.IsPrimary ? 1 : 0));
                    byte[] name = Encoding.UTF8.GetBytes(m.Name ?? "");
                    int nameLen = Math.Min(name.Length, 64);
                    ms.WriteByte((byte)nameLen);
                    ms.Write(name, 0, nameLen);
                }
                return ms.ToArray();
            }
        }

        public static bool TryDecodeMonitorList(byte[] payload, out List<MonitorDescriptor> monitors, out int activeIndex)
        {
            monitors = null;
            activeIndex = 0;
            if (payload == null || payload.Length < 2) return false;
            int count = payload[0];
            activeIndex = payload[1];
            if (count > 32) return false;

            var list = new List<MonitorDescriptor>(count);
            int off = 2;
            for (int i = 0; i < count; i++)
            {
                if (payload.Length - off < 18) return false;
                var m = new MonitorDescriptor();
                m.Index = i;
                m.Left = ReadInt32(payload, off);
                m.Top = ReadInt32(payload, off + 4);
                m.Width = ReadInt32(payload, off + 8);
                m.Height = ReadInt32(payload, off + 12);
                m.IsPrimary = payload[off + 16] != 0;
                int nameLen = payload[off + 17];
                off += 18;
                if (nameLen > 64 || payload.Length - off < nameLen) return false;
                m.Name = Encoding.UTF8.GetString(payload, off, nameLen);
                off += nameLen;
                if (m.Width <= 0 || m.Height <= 0) return false;
                list.Add(m);
            }
            if (off != payload.Length || (count > 0 && activeIndex >= count)) return false;

            monitors = list;
            return true;
        }

        private static void WriteUInt16(byte[] b, int off, ushort v)
        {
            b[off] = (byte)(v & 0xFF);
            b[off + 1] = (byte)((v >> 8) & 0xFF);
        }

        private static ushort ReadUInt16(byte[] b, int off)
        {
            return (ushort)(b[off] | (b[off + 1] << 8));
        }

        private static void WriteInt32(byte[] b, int off, int v)
        {
            b[off] = (byte)(v & 0xFF);
            b[off + 1] = (byte)((v >> 8) & 0xFF);
            b[off + 2] = (byte)((v >> 16) & 0xFF);
            b[off + 3] = (byte)((v >> 24) & 0xFF);
        }

        private static int ReadInt32(byte[] b, int off)
        {
            return b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24);
        }
    }
}
