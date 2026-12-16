using System;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace SecureRdpManager
{
    public static class RelayHelper
    {
        private static readonly Regex RoomTokenRegex = new Regex("^[A-Za-z0-9_-]{32,128}$", RegexOptions.Compiled);

        public static string GenerateRoomToken()
        {
            byte[] bytes = new byte[32]; // 256 bits of entropy
            using (var rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(bytes);
            }
            return Convert.ToBase64String(bytes)
                .Replace('+', '-')
                .Replace('/', '_')
                .TrimEnd('=');
        }

        public static bool IsValidRoomToken(string token)
        {
            return !string.IsNullOrWhiteSpace(token) && RoomTokenRegex.IsMatch(token.Trim());
        }

        public static string NormalizeAndValidateRelayUrl(string rawUrl, out string error)
        {
            error = null;
            if (string.IsNullOrWhiteSpace(rawUrl))
            {
                error = "Relay server URL is empty.";
                return null;
            }

            string trimmed = rawUrl.Trim();
            for (int i = 0; i < trimmed.Length; i++)
            {
                if (char.IsControl(trimmed[i]))
                {
                    error = "Relay URL contains invalid control characters.";
                    return null;
                }
            }

            // Allow pasting https://my-relay.fly.dev and normalize to wss://
            if (trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                trimmed = "wss://" + trimmed.Substring("https://".Length);
            else if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
                trimmed = "ws://" + trimmed.Substring("http://".Length);

            Uri uri;
            if (!Uri.TryCreate(trimmed, UriKind.Absolute, out uri))
            {
                error = "Relay URL is not a valid URL.";
                return null;
            }

            bool isLoopback = string.Equals(uri.Host, "127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(uri.Host, "localhost", StringComparison.OrdinalIgnoreCase);

            if (string.Equals(uri.Scheme, "ws", StringComparison.OrdinalIgnoreCase))
            {
                if (!isLoopback)
                {
                    error = "Security policy: remote relay servers must use encrypted wss:// (TLS).";
                    return null;
                }
            }
            else if (!string.Equals(uri.Scheme, "wss", StringComparison.OrdinalIgnoreCase))
            {
                error = "Relay URL must start with wss:// (or https://).";
                return null;
            }

            string baseStr = uri.GetLeftPart(UriPartial.Authority);
            string path = (uri.AbsolutePath ?? "").TrimEnd('/');
            if (string.IsNullOrEmpty(path))
                path = "/ws";
            else if (!path.EndsWith("/ws", StringComparison.OrdinalIgnoreCase))
                path = path + "/ws";

            return baseStr + path;
        }

        public static Uri BuildWsEndpoint(string normalizedRelayUrl, string role, string roomToken)
        {
            return new Uri(string.Format("{0}?role={1}&room={2}",
                normalizedRelayUrl,
                Uri.EscapeDataString(role),
                Uri.EscapeDataString(roomToken)));
        }
    }
}
