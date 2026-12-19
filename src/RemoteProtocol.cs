using System;
using System.Collections.Generic;
using System.IO;
using System.Numerics;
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
        ClipboardText = 8,  // Either side: UTF-8 text copied on that PC (shared clipboard)
        FileOffer = 9,      // Either side: uint32 id, int64 size, UTF-8 file name (see TransferCodec)
        FileChunk = 10,     // Either side: uint32 id, int64 offset, data (<= 64 KB)
        FileComplete = 11,  // Either side: uint32 id, 32-byte SHA-256 of the whole file
        FileCancel = 12,    // Either side: uint32 id, byte direction, UTF-8 reason
        ScreenUpdate = 13,  // Host -> Viewer: changed regions only (see ScreenUpdate / PacketCodec.EncodeScreenUpdate)
        MonitorList = 14,   // Host -> Viewer: monitors the host can share + which one is active
        HostCapabilities = 15, // Host -> Viewer: uint32 HostCapability flags (sent after EnableRegionUpdates and on change)
        VideoFrame = 16,    // Host -> Viewer: H.264 game-mode frame (see VideoFrameHeader / PacketCodec.EncodeVideoFrame)
        Ping = 17,          // Host -> Viewer: int64 host timestamp (ms); the viewer echoes it back unchanged (round-trip time)
        AudioFrame = 18,    // Host -> Viewer: game sound, one raw AAC-LC frame (see PacketCodec.EncodeAudioFrame)
        DirectOffer = 19,   // Host -> Viewer: token + addresses for a direct TCP link (see DirectLink.EncodeOffer)
        DirectSwitch = 20,  // Either side: last packet over the relay; everything after it uses the direct link
        GamepadState = 21,  // Viewer -> Host: one controller's buttons, triggers and sticks (see GamepadCodec)
        ChatMessage = 32,   // Either side: UTF-8 chat text (see ChatCodec). Older versions ignore it.
        HostNotice = 33,    // Host -> Viewer: UTF-8 one-line notice for the viewer (e.g. why a command was refused)
        TotpRequired = 34,  // Host -> Viewer: unattended access also needs an authenticator code (answer with TotpCode)
        TotpCode = 35,      // Viewer -> Host: 6-digit authenticator code, ASCII
        HostMacAddresses = 36, // Host -> Viewer after login: comma-separated MACs for Wake-on-LAN
        SystemInfo = 37,    // Host -> Viewer, answer to RequestSystemInfo: "label TAB value" lines (see SystemInfo.cs)
        Annotation = 38,    // Viewer -> Host: drawing on the host's screen (see AnnotationCodec)
        ShellOutput = 39,   // Host -> Viewer: UTF-8 text the remote command prompt printed
        ShellInput = 40,    // Viewer -> Host: one UTF-8 command line
        ShellClosed = 41    // Host -> Viewer: the command prompt ended or was refused (UTF-8 reason)
    }

    /// <summary>Chat messages: plain UTF-8 text, at most <see cref="MaxChars"/> characters, no control characters.</summary>
    public static class ChatCodec
    {
        public const int MaxChars = 2000;

        public static byte[] Encode(string text)
        {
            string clean = Clean(text);
            if (clean.Length == 0) throw new ArgumentException("Empty chat message.");
            return Encoding.UTF8.GetBytes(clean);
        }

        public static bool TryDecode(byte[] payload, out string text)
        {
            text = null;
            if (payload == null || payload.Length == 0 || payload.Length > MaxChars * 4) return false;
            try { text = Clean(new UTF8Encoding(false, true).GetString(payload)); }
            catch { return false; }
            return text.Length > 0;
        }

        /// <summary>Trims, drops control characters (keeps line breaks and tabs) and caps the length.</summary>
        public static string Clean(string text)
        {
            if (string.IsNullOrEmpty(text)) return "";
            var sb = new StringBuilder(Math.Min(text.Length, MaxChars));
            foreach (char c in text)
            {
                if (char.IsControl(c) && c != '\n' && c != '\t') continue;
                if (sb.Length >= MaxChars) break;
                sb.Append(c);
            }
            return sb.ToString().Trim();
        }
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
        /// <summary>Ctrl+Alt+Del. Only hosts running the OneLink background helper can act on it; older hosts ignore it.</summary>
        public const byte SecureAttention = 0x12;
        /// <summary>Game mode on: host switches to 60 fps H.264 video (only sent when HostCapability.VideoH264 is set).</summary>
        public const byte EnableVideo = 0x13;
        /// <summary>Game mode off: host goes back to change-only JPEG regions.</summary>
        public const byte DisableVideo = 0x14;
        /// <summary>Viewer wants the host's sound (only sent when HostCapability.Audio is set).</summary>
        public const byte EnableAudio = 0x15;
        public const byte DisableAudio = 0x16;
        /// <summary>Viewer can use a direct link (only sent when HostCapability.Direct is set).</summary>
        public const byte RequestDirect = 0x17;
        /// <summary>Restart the remote PC. Hosts only do it for unattended-password sessions, so the viewer can reconnect.</summary>
        public const byte RestartHost = 0x20;
        /// <summary>Privacy mode: black out the remote PC's own screen and ignore its local mouse/keyboard (unattended sessions only).</summary>
        public const byte PrivacyOn = 0x21;
        public const byte PrivacyOff = 0x22;
        /// <summary>The viewer started / stopped recording the session (on the viewer's PC). The host shows it.</summary>
        public const byte RecordingStarted = 0x23;
        public const byte RecordingStopped = 0x24;
        /// <summary>Viewer asks for the host's system info (packet 37 answers).</summary>
        public const byte RequestSystemInfo = 0x25;
        /// <summary>Open / close a command prompt on the host (unattended-password sessions only, runs as the signed-in user).</summary>
        public const byte ShellOpen = 0x26;
        public const byte ShellClose = 0x27;
        /// <summary>Restart the remote PC in Safe Mode with networking, for one boot (unattended-password sessions only).</summary>
        public const byte RestartHostSafeMode = 0x29;
        /// <summary>Install a virtual monitor on a host that has none (unattended-password sessions only).</summary>
        public const byte AddVirtualDisplay = 0x28;
    }

    /// <summary>Flags in a HostCapabilities packet. Viewers only use features the host announced.</summary>
    public static class HostCapability
    {
        /// <summary>Host understands relative mouse moves and position-less buttons (RemoteMouseAction | RelativeFlag).</summary>
        public const uint RelativeMouse = 1;
        /// <summary>Host can encode H.264 game-mode video.</summary>
        public const uint VideoH264 = 2;
        /// <summary>Game-mode video is currently being sent.</summary>
        public const uint VideoActive = 4;
        /// <summary>Host can capture and send its sound (AAC).</summary>
        public const uint Audio = 8;
        /// <summary>Host can offer a direct TCP link that skips the relay.</summary>
        public const uint Direct = 16;
        /// <summary>Host can create virtual Xbox controllers (ViGEmBus driver installed).</summary>
        public const uint Gamepad = 32;
    }

    /// <summary>Metadata in front of every H.264 game-mode frame.</summary>
    public sealed class VideoFrameHeader
    {
        public byte MonitorIndex;
        public bool IsKeyframe;
        public bool CursorVisible;
        public ushort CursorX;
        public ushort CursorY;
        public int SourceWidth;
        public int SourceHeight;
        public int VideoWidth;
        public int VideoHeight;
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

    public static class RemoteMouseFlags
    {
        /// <summary>
        /// OR'ed into the action byte: Move carries signed deltas (int16 in the X/Y fields) instead of an
        /// absolute position, and buttons/wheel don't move the pointer. Only sent to hosts that announce
        /// HostCapability.RelativeMouse (older hosts would treat the deltas as a position).
        /// </summary>
        public const byte Relative = 0x80;
    }

    /// <summary>
    /// TeamViewer-style Partner ID / Session PIN helpers. Sessions are keyed by a SPAKE2 PIN-authenticated
    /// key exchange (<see cref="RemoteHandshake"/>) feeding AES-256-CBC + HMAC-SHA256 with sequence
    /// numbers (<see cref="E2ESessionCipher"/>), so the relay never sees plaintext screen frames, mouse
    /// coordinates or keystrokes, and cannot brute-force the PIN from recorded traffic.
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
        /// A session PIN is digits only (spaces and dashes allowed). Anything else is an unattended password,
        /// which must contain a letter or symbol, so the two can never be confused.
        /// </summary>
        public static CredentialKind ClassifyCredential(string raw)
        {
            string t = (raw ?? "").Trim();
            foreach (char c in t)
            {
                if (!(c >= '0' && c <= '9') && c != ' ' && c != '-') return CredentialKind.UnattendedPassword;
            }
            return CredentialKind.SessionPin;
        }

        public const int MinUnattendedPasswordLength = 8;
        public const int MaxUnattendedPasswordLength = 128;

        /// <summary>Returns null if the password is acceptable, otherwise a message for the user.</summary>
        public static string ValidateUnattendedPassword(string password)
        {
            string p = password ?? "";
            if (p.Length != p.Trim().Length) return "The password can't start or end with a space.";
            if (p.Length < MinUnattendedPasswordLength) return "Use at least " + MinUnattendedPasswordLength + " characters.";
            if (p.Length > MaxUnattendedPasswordLength) return "Use at most " + MaxUnattendedPasswordLength + " characters.";
            if (ClassifyCredential(p) != CredentialKind.UnattendedPassword) return "Include at least one letter or symbol, so it can't be mistaken for a PIN.";
            if (new HashSet<char>(p).Count < 4) return "That password is too easy to guess. Mix in more different characters.";
            return null;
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
    /// End-to-End Authenticated Cipher (AES-256-CBC + HMAC-SHA256, Encrypt-then-MAC) with
    /// per-direction keys and a per-packet sequence counter.
    /// Keys come from the SPAKE2 handshake (see <see cref="RemoteHandshake"/>), so every session has
    /// fresh keys and packets recorded from one session are useless in another.
    /// Wire format: [8-byte big-endian sequence][16-byte IV][ciphertext][32-byte HMAC-SHA256(seq || IV || ciphertext)]
    /// Plaintext format: [1-byte RemotePacketType][payload]
    /// The receiver only accepts the exact next sequence number, so a replayed, reordered or dropped
    /// packet (e.g. a captured mouse click or keystroke re-injected by the relay) is rejected.
    /// The sender must encrypt and send under one lock so packets hit the wire in counter order.
    /// </summary>
    public sealed class E2ESessionCipher : IDisposable
    {
        public const int SequenceSize = 8;
        public const int IvSize = 16;
        public const int TagSize = 32;

        private readonly byte[] _sendEncKey;
        private readonly byte[] _sendMacKey;
        private readonly byte[] _recvEncKey;
        private readonly byte[] _recvMacKey;
        private readonly object _sendGate = new object();
        private readonly object _recvGate = new object();
        private ulong _sendSeq;
        private ulong _recvSeq;

        /// <summary>
        /// Derives directional keys from the SPAKE2 shared secret Ke.
        /// </summary>
        public E2ESessionCipher(byte[] sharedKey, byte[] transcriptHash, bool isHost)
        {
            if (sharedKey == null || sharedKey.Length < 16) throw new ArgumentException("Shared key too short.");
            byte[] okm = Kdf.HkdfSha256(sharedKey, transcriptHash, Encoding.ASCII.GetBytes("OneLink-E2E-v2 session keys"), 128);
            byte[] v2hEnc = Slice(okm, 0), v2hMac = Slice(okm, 32), h2vEnc = Slice(okm, 64), h2vMac = Slice(okm, 96);
            Array.Clear(okm, 0, okm.Length);
            if (isHost)
            {
                _sendEncKey = h2vEnc; _sendMacKey = h2vMac;
                _recvEncKey = v2hEnc; _recvMacKey = v2hMac;
            }
            else
            {
                _sendEncKey = v2hEnc; _sendMacKey = v2hMac;
                _recvEncKey = h2vEnc; _recvMacKey = h2vMac;
            }
        }

        private static byte[] Slice(byte[] src, int off)
        {
            byte[] b = new byte[32];
            Buffer.BlockCopy(src, off, b, 0, 32);
            return b;
        }

        public ulong NextSendSequence { get { lock (_sendGate) return _sendSeq; } }
        public ulong NextReceiveSequence { get { lock (_recvGate) return _recvSeq; } }

        public byte[] EncryptPacket(RemotePacketType type, byte[] payload)
        {
            int payloadLen = payload == null ? 0 : payload.Length;
            byte[] plain = new byte[1 + payloadLen];
            plain[0] = (byte)type;
            if (payloadLen > 0)
                Buffer.BlockCopy(payload, 0, plain, 1, payloadLen);

            byte[] iv = new byte[IvSize];
            using (var rng = new RNGCryptoServiceProvider()) rng.GetBytes(iv);

            byte[] cipher;
            using (var aes = Aes.Create())
            {
                aes.KeySize = 256;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = _sendEncKey;
                aes.IV = iv;
                using (var enc = aes.CreateEncryptor())
                {
                    cipher = enc.TransformFinalBlock(plain, 0, plain.Length);
                }
            }

            ulong seq;
            lock (_sendGate)
            {
                if (_sendSeq == ulong.MaxValue) throw new InvalidOperationException("Session sequence exhausted.");
                seq = _sendSeq++;
            }

            int headerLen = SequenceSize + IvSize;
            byte[] output = new byte[headerLen + cipher.Length + TagSize];
            WriteUInt64BE(output, 0, seq);
            Buffer.BlockCopy(iv, 0, output, SequenceSize, IvSize);
            Buffer.BlockCopy(cipher, 0, output, headerLen, cipher.Length);

            using (var hmac = new HMACSHA256(_sendMacKey))
            {
                byte[] tag = hmac.ComputeHash(output, 0, headerLen + cipher.Length);
                Buffer.BlockCopy(tag, 0, output, headerLen + cipher.Length, TagSize);
            }

            return output;
        }

        public bool TryDecryptPacket(byte[] frame, out RemotePacketType type, out byte[] payload)
        {
            type = RemotePacketType.Disconnect;
            payload = null;

            int headerLen = SequenceSize + IvSize;
            if (frame == null || frame.Length < headerLen + 16 + TagSize)
                return false;
            if ((frame.Length - headerLen - TagSize) % 16 != 0)
                return false;

            int macOffset = frame.Length - TagSize;
            using (var hmac = new HMACSHA256(_recvMacKey))
            {
                byte[] expectedTag = hmac.ComputeHash(frame, 0, macOffset);
                if (!ConstantTimeEquals(expectedTag, 0, frame, macOffset, TagSize))
                    return false;
            }

            // Authentic — now enforce strict ordering (replay / reorder / drop protection).
            ulong seq = ReadUInt64BE(frame, 0);
            lock (_recvGate)
            {
                if (seq != _recvSeq) return false;
                _recvSeq++;
            }

            byte[] iv = new byte[IvSize];
            Buffer.BlockCopy(frame, SequenceSize, iv, 0, IvSize);
            int cipherLen = macOffset - headerLen;

            try
            {
                byte[] plain;
                using (var aes = Aes.Create())
                {
                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;
                    aes.Key = _recvEncKey;
                    aes.IV = iv;
                    using (var dec = aes.CreateDecryptor())
                    {
                        plain = dec.TransformFinalBlock(frame, headerLen, cipherLen);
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

        private static void WriteUInt64BE(byte[] b, int off, ulong v)
        {
            for (int i = 0; i < 8; i++) b[off + i] = (byte)(v >> (56 - 8 * i));
        }

        private static ulong ReadUInt64BE(byte[] b, int off)
        {
            ulong v = 0;
            for (int i = 0; i < 8; i++) v = (v << 8) | b[off + i];
            return v;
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
            Array.Clear(_sendEncKey, 0, _sendEncKey.Length);
            Array.Clear(_sendMacKey, 0, _sendMacKey.Length);
            Array.Clear(_recvEncKey, 0, _recvEncKey.Length);
            Array.Clear(_recvMacKey, 0, _recvMacKey.Length);
        }
    }

    public enum HandshakeMessageType : byte
    {
        ViewerShare = 1,   // Viewer -> Host: pA (65 bytes)
        HostShare = 2,     // Host -> Viewer: pB (65 bytes)
        ViewerConfirm = 3, // Viewer -> Host: cA (32 bytes)
        HostConfirm = 4,   // Host -> Viewer: cB (32 bytes)
        ViewerSharePassword = 5, // Viewer -> Host: pA (65 bytes), keyed with the unattended password instead of the PIN
        Error = 0x7F       // Host -> Viewer: byte HandshakeErrorCode, uint32 BE retry-after seconds (unauthenticated, informational)
    }

    public enum HandshakeErrorCode : byte
    {
        WrongPin = 1,
        LockedOut = 2,
        Protocol = 3,
        /// <summary>The host has no PIN (or no unattended password) set, so that kind of credential can't work.</summary>
        CredentialNotAvailable = 4
    }

    /// <summary>What a viewer typed to get in: the temporary session PIN or the host's unattended password.</summary>
    public enum CredentialKind
    {
        SessionPin,
        UnattendedPassword
    }

    /// <summary>
    /// PIN-authenticated key exchange between viewer (SPAKE2 party A) and host (party B).
    ///
    ///   Viewer                         Host
    ///   ViewerShare(pA)        --->
    ///                          <---    HostShare(pB)
    ///   ViewerConfirm(cA)      --->    host checks cA; wrong PIN => counted failure, nothing else revealed
    ///                          <---    HostConfirm(cB)   viewer checks cB (proves host knows the PIN)
    ///   ...E2ESessionCipher packets in both directions...
    ///
    /// The host never sends anything derived from its key before it has checked the viewer's
    /// confirmation, so a viewer that abandons the handshake learns nothing, and each wrong
    /// confirmation costs the attacker one counted attempt.
    /// Handshake frames: [4-byte magic "OLHS"][1-byte version = 2][1-byte HandshakeMessageType][body]
    /// </summary>
    public sealed class RemoteHandshake
    {
        public const byte ProtocolVersion = 2;
        private static readonly byte[] Magic = { 0x4F, 0x4C, 0x48, 0x53 }; // "OLHS"
        private const int HeaderSize = 6;

        private readonly bool _isHost;
        private readonly Spake2 _spake;
        private readonly CredentialKind _kind;
        private bool _finished;

        private RemoteHandshake(bool isHost, string partnerId, BigInteger w, CredentialKind kind)
        {
            _isHost = isHost;
            _kind = kind;
            string cleanId = RemoteProtocol.NormalizeDigits(partnerId);
            if (cleanId.Length != 9) throw new ArgumentException("Partner ID must be 9 digits.");
            _spake = new Spake2(!isHost,
                Encoding.UTF8.GetBytes("onelink-viewer"),
                Encoding.UTF8.GetBytes("onelink-host:" + cleanId),
                w);
        }

        /// <summary>Derives the password scalar once (PBKDF2 is deliberately slow) so a host can reuse it per handshake.</summary>
        public static BigInteger DerivePinScalar(string partnerId, string sessionPin)
        {
            string cleanId = RemoteProtocol.NormalizeDigits(partnerId);
            string cleanPin = RemoteProtocol.NormalizeDigits(sessionPin);
            if (cleanId.Length != 9) throw new ArgumentException("Partner ID must be 9 digits.");
            if (cleanPin.Length < 4) throw new ArgumentException("Session PIN must be at least 4 digits.");
            return Spake2.DerivePasswordScalar(cleanPin, cleanId);
        }

        /// <summary>
        /// Derives the scalar for an unattended password. Domain-separated from PINs, so a password can never
        /// open a PIN session or the other way round.
        /// </summary>
        public static BigInteger DeriveUnattendedScalar(string partnerId, string password)
        {
            string cleanId = RemoteProtocol.NormalizeDigits(partnerId);
            if (cleanId.Length != 9) throw new ArgumentException("Partner ID must be 9 digits.");
            if (string.IsNullOrEmpty(password)) throw new ArgumentException("Password is empty.");
            return Spake2.DerivePasswordScalar("unattended-password:" + password, cleanId);
        }

        /// <summary>Viewer side. A digits-only credential is the session PIN, anything else the unattended password.</summary>
        public static RemoteHandshake ForViewer(string partnerId, string credential)
        {
            CredentialKind kind = RemoteProtocol.ClassifyCredential(credential);
            BigInteger w = kind == CredentialKind.SessionPin
                ? DerivePinScalar(partnerId, credential)
                : DeriveUnattendedScalar(partnerId, credential);
            return new RemoteHandshake(false, partnerId, w, kind);
        }

        public static RemoteHandshake ForHost(string partnerId, BigInteger pinScalar)
        {
            return new RemoteHandshake(true, partnerId, pinScalar, CredentialKind.SessionPin);
        }

        public static RemoteHandshake ForHost(string partnerId, BigInteger scalar, CredentialKind kind)
        {
            return new RemoteHandshake(true, partnerId, scalar, kind);
        }

        public CredentialKind Kind { get { return _kind; } }

        /// <summary>Viewer: first message.</summary>
        public byte[] CreateViewerShare()
        {
            if (_isHost) throw new InvalidOperationException("Host does not send ViewerShare.");
            return Encode(_kind == CredentialKind.UnattendedPassword ? HandshakeMessageType.ViewerSharePassword : HandshakeMessageType.ViewerShare,
                _spake.MyShare);
        }

        /// <summary>Host: handles ViewerShare and returns HostShare. False on malformed input.</summary>
        public bool TryHandleViewerShare(byte[] pA, out byte[] hostShareMessage)
        {
            hostShareMessage = null;
            if (!_isHost || _finished || pA == null || pA.Length != 65) return false;
            if (!_spake.TryFinish(pA)) return false;
            hostShareMessage = Encode(HandshakeMessageType.HostShare, _spake.MyShare);
            return true;
        }

        /// <summary>Viewer: handles HostShare and returns ViewerConfirm. False on malformed input.</summary>
        public bool TryHandleHostShare(byte[] pB, out byte[] viewerConfirmMessage)
        {
            viewerConfirmMessage = null;
            if (_isHost || _finished || pB == null || pB.Length != 65) return false;
            if (!_spake.TryFinish(pB)) return false;
            viewerConfirmMessage = Encode(HandshakeMessageType.ViewerConfirm, _spake.ConfirmationA());
            return true;
        }

        /// <summary>
        /// Host: checks the viewer's confirmation. False means the viewer used the wrong PIN (or tampered).
        /// On success returns HostConfirm and the established session cipher.
        /// </summary>
        public bool TryHandleViewerConfirm(byte[] cA, out byte[] hostConfirmMessage, out E2ESessionCipher cipher)
        {
            hostConfirmMessage = null;
            cipher = null;
            if (!_isHost || _finished || _spake.Ke == null) return false;
            _finished = true; // exactly one guess per handshake
            if (!_spake.VerifyPeerConfirmation(cA)) return false;
            hostConfirmMessage = Encode(HandshakeMessageType.HostConfirm, _spake.ConfirmationB());
            cipher = BuildCipher();
            return true;
        }

        /// <summary>Viewer: checks the host's confirmation, proving the host knows the PIN.</summary>
        public bool TryHandleHostConfirm(byte[] cB, out E2ESessionCipher cipher)
        {
            cipher = null;
            if (_isHost || _finished || _spake.Ke == null) return false;
            _finished = true;
            if (!_spake.VerifyPeerConfirmation(cB)) return false;
            cipher = BuildCipher();
            return true;
        }

        private E2ESessionCipher BuildCipher()
        {
            byte[] th;
            using (var sha = SHA256.Create()) th = sha.ComputeHash(_spake.Transcript);
            return new E2ESessionCipher(_spake.Ke, th, _isHost);
        }

        public static byte[] Encode(HandshakeMessageType type, byte[] body)
        {
            int len = body == null ? 0 : body.Length;
            byte[] o = new byte[HeaderSize + len];
            Buffer.BlockCopy(Magic, 0, o, 0, 4);
            o[4] = ProtocolVersion;
            o[5] = (byte)type;
            if (len > 0) Buffer.BlockCopy(body, 0, o, HeaderSize, len);
            return o;
        }

        public static byte[] EncodeError(HandshakeErrorCode code, int retryAfterSeconds)
        {
            uint s = (uint)Math.Max(0, retryAfterSeconds);
            return Encode(HandshakeMessageType.Error, new byte[] { (byte)code, (byte)(s >> 24), (byte)(s >> 16), (byte)(s >> 8), (byte)s });
        }

        public static bool TryDecodeError(byte[] body, out HandshakeErrorCode code, out int retryAfterSeconds)
        {
            code = HandshakeErrorCode.Protocol;
            retryAfterSeconds = 0;
            if (body == null || body.Length < 5) return false;
            code = (HandshakeErrorCode)body[0];
            uint s = ((uint)body[1] << 24) | ((uint)body[2] << 16) | ((uint)body[3] << 8) | body[4];
            retryAfterSeconds = (int)Math.Min(s, int.MaxValue);
            return true;
        }

        /// <summary>
        /// True when the frame starts with the handshake magic, whatever its version. A binary frame without it
        /// that reaches a viewer before the handshake is an encrypted packet the host sent to the previous viewer
        /// just before that viewer left (the relay forwards it to whoever is in the room): skip it.
        /// </summary>
        public static bool HasHandshakeMagic(byte[] frame)
        {
            if (frame == null || frame.Length < 4) return false;
            for (int i = 0; i < 4; i++) if (frame[i] != Magic[i]) return false;
            return true;
        }

        /// <summary>
        /// Parses a handshake frame. Returns false for anything that isn't a version-2 OneLink
        /// handshake frame (e.g. a packet from an older 0.0.7 client).
        /// </summary>
        public static bool TryDecode(byte[] frame, out HandshakeMessageType type, out byte[] body)
        {
            type = HandshakeMessageType.Error;
            body = null;
            if (frame == null || frame.Length < HeaderSize || frame.Length > 1024) return false;
            for (int i = 0; i < 4; i++) if (frame[i] != Magic[i]) return false;
            if (frame[4] != ProtocolVersion) return false;
            type = (HandshakeMessageType)frame[5];
            body = new byte[frame.Length - HeaderSize];
            Buffer.BlockCopy(frame, HeaderSize, body, 0, body.Length);
            return true;
        }
    }

    /// <summary>
    /// Host-side wrong-PIN throttle. The first <see cref="FreeAttempts"/> wrong PINs are allowed back to back;
    /// each further wrong PIN locks new attempts out for BaseLockout * 2^(n-1), capped at MaxLockout.
    /// A correct PIN resets the counter. Works even if the relay is hostile or out of date.
    /// </summary>
    public sealed class PinAttemptLimiter
    {
        private readonly object _gate = new object();
        private readonly Func<DateTime> _clock;
        private int _failures;
        private DateTime _lockedUntil = DateTime.MinValue;

        public int FreeAttempts { get; private set; }
        public TimeSpan BaseLockout { get; private set; }
        public TimeSpan MaxLockout { get; private set; }

        public PinAttemptLimiter() : this(5, TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(30), null) { }

        public PinAttemptLimiter(int freeAttempts, TimeSpan baseLockout, TimeSpan maxLockout, Func<DateTime> clock)
        {
            FreeAttempts = Math.Max(1, freeAttempts);
            BaseLockout = baseLockout;
            MaxLockout = maxLockout;
            _clock = clock ?? (() => DateTime.UtcNow);
        }

        public int Failures { get { lock (_gate) return _failures; } }

        public bool IsLockedOut(out TimeSpan remaining)
        {
            lock (_gate)
            {
                DateTime now = _clock();
                remaining = _lockedUntil > now ? _lockedUntil - now : TimeSpan.Zero;
                return remaining > TimeSpan.Zero;
            }
        }

        /// <summary>Records a wrong PIN and returns the lockout now in force (zero if none).</summary>
        public TimeSpan RecordFailure()
        {
            lock (_gate)
            {
                _failures++;
                if (_failures < FreeAttempts) return TimeSpan.Zero;
                int over = Math.Min(_failures - FreeAttempts, 20);
                double secs = BaseLockout.TotalSeconds * Math.Pow(2, over);
                TimeSpan lockout = TimeSpan.FromSeconds(Math.Min(secs, MaxLockout.TotalSeconds));
                _lockedUntil = _clock() + lockout;
                return lockout;
            }
        }

        public void RecordSuccess()
        {
            lock (_gate)
            {
                _failures = 0;
                _lockedUntil = DateTime.MinValue;
            }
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

        /// <summary>Relative mouse event (pointer-lock / game mode). dx, dy are clamped to int16.</summary>
        public static byte[] EncodeRelativeMouseEvent(RemoteMouseAction action, int dx, int dy, int wheelDelta)
        {
            short sx = (short)Math.Max(short.MinValue, Math.Min(short.MaxValue, dx));
            short sy = (short)Math.Max(short.MinValue, Math.Min(short.MaxValue, dy));
            byte[] buf = EncodeMouseEvent(action, unchecked((ushort)sx), unchecked((ushort)sy), wheelDelta);
            buf[0] = (byte)((byte)action | RemoteMouseFlags.Relative);
            return buf;
        }

        /// <summary>Splits an action byte from TryDecodeMouseEvent into the action and the relative flag.</summary>
        public static RemoteMouseAction SplitMouseAction(RemoteMouseAction raw, out bool relative)
        {
            relative = ((byte)raw & RemoteMouseFlags.Relative) != 0;
            return (RemoteMouseAction)((byte)raw & 0x7F);
        }

        public static byte[] EncodeHostCapabilities(uint flags)
        {
            byte[] buf = new byte[4];
            WriteInt32(buf, 0, unchecked((int)flags));
            return buf;
        }

        public static bool TryDecodeHostCapabilities(byte[] payload, out uint flags)
        {
            flags = 0;
            if (payload == null || payload.Length < 4) return false;
            flags = unchecked((uint)ReadInt32(payload, 0));
            return true;
        }

        public const byte VideoFrameVersion = 1;
        public const int VideoFrameHeaderSize = 26;
        /// <summary>Largest H.264 frame we accept (the relay caps frames at 2 MB).</summary>
        public const int MaxVideoFrameBytes = 1900 * 1024;

        /// <summary>
        /// [version][monitor][flags: 1 keyframe, 2 cursor visible][cursorX u16][cursorY u16]
        /// [sourceW i32][sourceH i32][videoW i32][videoH i32][h264 Annex B bytes, may be empty = cursor-only]
        /// </summary>
        public static byte[] EncodeVideoFrame(VideoFrameHeader h, byte[] h264, int h264Offset, int h264Length)
        {
            if (h264 == null) { h264 = new byte[0]; h264Offset = 0; h264Length = 0; }
            byte[] buf = new byte[VideoFrameHeaderSize + h264Length];
            buf[0] = VideoFrameVersion;
            buf[1] = h.MonitorIndex;
            buf[2] = (byte)((h.IsKeyframe ? 1 : 0) | (h.CursorVisible ? 2 : 0));
            buf[3] = (byte)(h.CursorX & 0xFF);
            buf[4] = (byte)(h.CursorX >> 8);
            buf[5] = (byte)(h.CursorY & 0xFF);
            buf[6] = (byte)(h.CursorY >> 8);
            WriteInt32(buf, 7, h.SourceWidth);
            WriteInt32(buf, 11, h.SourceHeight);
            WriteInt32(buf, 15, h.VideoWidth);
            WriteInt32(buf, 19, h.VideoHeight);
            buf[23] = 0; buf[24] = 0; buf[25] = 0; // reserved
            if (h264Length > 0) Buffer.BlockCopy(h264, h264Offset, buf, VideoFrameHeaderSize, h264Length);
            return buf;
        }

        public static bool TryDecodeVideoFrame(byte[] payload, out VideoFrameHeader h, out int h264Offset, out int h264Length)
        {
            h = null; h264Offset = 0; h264Length = 0;
            if (payload == null || payload.Length < VideoFrameHeaderSize || payload[0] != VideoFrameVersion) return false;
            var hdr = new VideoFrameHeader
            {
                MonitorIndex = payload[1],
                IsKeyframe = (payload[2] & 1) != 0,
                CursorVisible = (payload[2] & 2) != 0,
                CursorX = (ushort)(payload[3] | (payload[4] << 8)),
                CursorY = (ushort)(payload[5] | (payload[6] << 8)),
                SourceWidth = ReadInt32(payload, 7),
                SourceHeight = ReadInt32(payload, 11),
                VideoWidth = ReadInt32(payload, 15),
                VideoHeight = ReadInt32(payload, 19)
            };
            if (hdr.SourceWidth <= 0 || hdr.SourceHeight <= 0 || hdr.SourceWidth > MaxCanvasDimension || hdr.SourceHeight > MaxCanvasDimension) return false;
            if (hdr.VideoWidth <= 0 || hdr.VideoHeight <= 0 || hdr.VideoWidth > MaxCanvasDimension || hdr.VideoHeight > MaxCanvasDimension) return false;
            if ((hdr.VideoWidth & 1) != 0 || (hdr.VideoHeight & 1) != 0) return false;
            h264Offset = VideoFrameHeaderSize;
            h264Length = payload.Length - VideoFrameHeaderSize;
            if (h264Length > MaxVideoFrameBytes) return false;
            h = hdr;
            return true;
        }

        public const byte AudioFrameVersion = 1;

        /// <summary>[version][channels][sampleRate i32][raw AAC frame]</summary>
        public static byte[] EncodeAudioFrame(int sampleRate, byte[] aac)
        {
            byte[] buf = new byte[6 + aac.Length];
            buf[0] = AudioFrameVersion;
            buf[1] = 2;
            WriteInt32(buf, 2, sampleRate);
            Buffer.BlockCopy(aac, 0, buf, 6, aac.Length);
            return buf;
        }

        public static bool TryDecodeAudioFrame(byte[] payload, out int sampleRate, out int offset, out int length)
        {
            sampleRate = 0; offset = 0; length = 0;
            if (payload == null || payload.Length < 8 || payload[0] != AudioFrameVersion || payload[1] != 2) return false;
            sampleRate = ReadInt32(payload, 2);
            if (sampleRate != 44100 && sampleRate != 48000) return false;
            offset = 6;
            length = payload.Length - 6;
            return length <= 8192;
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
