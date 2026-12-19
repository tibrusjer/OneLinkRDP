using System;
using System.Security.Cryptography;
using System.Text;

namespace SecureRdpManager
{
    /// <summary>
    /// RFC 6238 time-based one-time codes (6 digits, 30 s, HMAC-SHA1), the kind Google Authenticator, Microsoft
    /// Authenticator and 1Password show. Used as an optional second factor for unattended access.
    /// </summary>
    public static class Totp
    {
        public const int Digits = 6;
        public const int StepSeconds = 30;
        private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

        public static byte[] NewSecret()
        {
            byte[] b = new byte[20];
            using (var rng = new RNGCryptoServiceProvider()) rng.GetBytes(b);
            return b;
        }

        public static long StepFor(DateTime utc)
        {
            return (long)Math.Floor((utc - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds / StepSeconds);
        }

        public static string Code(byte[] secret, long step)
        {
            byte[] counter = new byte[8];
            for (int i = 7; i >= 0; i--) { counter[i] = (byte)(step & 0xFF); step >>= 8; }
            byte[] hash;
            using (var h = new HMACSHA1(secret)) hash = h.ComputeHash(counter);
            int offset = hash[hash.Length - 1] & 0x0F;
            int bin = ((hash[offset] & 0x7F) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
            return (bin % 1000000).ToString("D6");
        }

        /// <summary>
        /// Checks a code against the current step and one step either side (clock drift). Returns the matching step,
        /// or -1. Callers reject a step they already accepted, so a code can't be used twice.
        /// </summary>
        public static long Verify(byte[] secret, string code, DateTime utc)
        {
            string c = RemoteProtocol.NormalizeDigits(code);
            if (secret == null || c.Length != Digits) return -1;
            long now = StepFor(utc);
            for (long s = now - 1; s <= now + 1; s++)
            {
                if (FixedTimeEquals(Code(secret, s), c)) return s;
            }
            return -1;
        }

        /// <summary>Digits of a typed code ("123 456" -> "123456"), or null when it isn't exactly 6 digits.</summary>
        public static string Normalize(string typed)
        {
            if (typed == null) return null;
            var sb = new StringBuilder();
            foreach (char ch in typed)
            {
                if (ch >= '0' && ch <= '9') sb.Append(ch);
                else if (ch != ' ' && ch != '-') return null;
            }
            return sb.Length == Digits ? sb.ToString() : null;
        }

        private static bool FixedTimeEquals(string a, string b)
        {
            if (a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }

        public static string ToBase32(byte[] data)
        {
            var sb = new StringBuilder();
            int buffer = 0, bits = 0;
            foreach (byte b in data)
            {
                buffer = (buffer << 8) | b;
                bits += 8;
                while (bits >= 5)
                {
                    sb.Append(Base32Alphabet[(buffer >> (bits - 5)) & 31]);
                    bits -= 5;
                }
            }
            if (bits > 0) sb.Append(Base32Alphabet[(buffer << (5 - bits)) & 31]);
            return sb.ToString();
        }

        public static byte[] FromBase32(string text)
        {
            if (string.IsNullOrEmpty(text)) return null;
            string t = text.Replace(" ", "").Replace("-", "").TrimEnd('=').ToUpperInvariant();
            var bytes = new System.Collections.Generic.List<byte>();
            int buffer = 0, bits = 0;
            foreach (char ch in t)
            {
                int v = Base32Alphabet.IndexOf(ch);
                if (v < 0) return null;
                buffer = (buffer << 5) | v;
                bits += 5;
                if (bits >= 8)
                {
                    bytes.Add((byte)((buffer >> (bits - 8)) & 0xFF));
                    bits -= 8;
                }
            }
            return bytes.ToArray();
        }

        /// <summary>Secret in groups of four for typing into an authenticator app by hand.</summary>
        public static string Grouped(byte[] secret)
        {
            string b = ToBase32(secret);
            var sb = new StringBuilder();
            for (int i = 0; i < b.Length; i++)
            {
                if (i > 0 && i % 4 == 0) sb.Append(' ');
                sb.Append(b[i]);
            }
            return sb.ToString();
        }

        /// <summary>otpauth:// link for apps that accept one (and for a QR code).</summary>
        public static string OtpAuthUri(byte[] secret, string partnerId)
        {
            string label = Uri.EscapeDataString("OneLink:" + RemoteProtocol.FormatPartnerId(partnerId));
            return "otpauth://totp/" + label + "?secret=" + ToBase32(secret) + "&issuer=OneLink&digits=6&period=30";
        }
    }
}
