using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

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
            // A relay with a self-signed certificate (one hosted from the OneLink app) is pinned:
            // wss://203.0.113.5:443#sha256=<certificate hash>. The pin travels with the URL everywhere.
            string pin = null;
            int hash = trimmed.IndexOf('#');
            if (hash >= 0)
            {
                string frag = trimmed.Substring(hash + 1).Trim();
                trimmed = trimmed.Substring(0, hash).Trim();
                if (!frag.StartsWith("sha256=", StringComparison.OrdinalIgnoreCase) || !IsValidPin(frag.Substring(7)))
                {
                    error = "Relay URL has an invalid certificate pin (expected #sha256= and 64 hex digits).";
                    return null;
                }
                pin = frag.Substring(7).ToLowerInvariant();
            }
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

            if (pin != null && !string.Equals(uri.Scheme, "wss", StringComparison.OrdinalIgnoreCase))
            {
                error = "A certificate pin needs a wss:// relay URL.";
                return null;
            }
            return baseStr + path + (pin != null ? "#sha256=" + pin : "");
        }

        public static Uri BuildWsEndpoint(string normalizedRelayUrl, string role, string roomToken)
        {
            string url = StripPin(normalizedRelayUrl);
            return new Uri(string.Format("{0}?role={1}&room={2}",
                url,
                Uri.EscapeDataString(role),
                Uri.EscapeDataString(roomToken)));
        }

        private static readonly HashSet<string> TrustedPins = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private static bool _pinCallbackInstalled;

        private static bool IsValidPin(string hex)
        {
            if (hex == null || hex.Length != 64) return false;
            foreach (char c in hex)
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
            return true;
        }

        /// <summary>SHA-256 of a certificate, lower-case hex: the pin written after #sha256= in a relay URL.</summary>
        public static string CertificatePin(X509Certificate cert)
        {
            using (var sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(cert.GetRawCertData());
                var sb = new StringBuilder(64);
                foreach (byte b in h) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
        }

        /// <summary>The certificate pin of a relay URL, or null when it has none.</summary>
        public static string GetPin(string relayUrl)
        {
            if (string.IsNullOrEmpty(relayUrl)) return null;
            int i = relayUrl.IndexOf("#sha256=", StringComparison.OrdinalIgnoreCase);
            if (i < 0) return null;
            string pin = relayUrl.Substring(i + 8).Trim();
            return IsValidPin(pin) ? pin.ToLowerInvariant() : null;
        }

        /// <summary>
        /// The relay URL without its pin, for connecting. When the URL has a pin, the certificate with that hash
        /// is trusted from now on in this process (even though it's self-signed and has no host name).
        /// </summary>
        public static string StripPin(string relayUrl)
        {
            if (string.IsNullOrEmpty(relayUrl)) return relayUrl;
            int i = relayUrl.IndexOf('#');
            if (i < 0) return relayUrl;
            string pin = GetPin(relayUrl);
            if (pin != null) TrustCertificatePin(pin);
            return relayUrl.Substring(0, i);
        }

        public static void TrustCertificatePin(string pin)
        {
            lock (TrustedPins)
            {
                TrustedPins.Add(pin);
                if (_pinCallbackInstalled) return;
                _pinCallbackInstalled = true;
            }
            ServicePointManager.ServerCertificateValidationCallback += ValidateWithPins;
        }

        private static bool ValidateWithPins(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors)
        {
            if (errors == SslPolicyErrors.None) return true;
            if (cert == null) return false;
            // An exact certificate hash match is stronger than a CA check, so it overrides name and chain errors.
            string pin = CertificatePin(cert);
            lock (TrustedPins) return TrustedPins.Contains(pin);
        }

        /// <summary>Prefix of a relay setup code, which carries a self-hosted relay's URL and secret to other PCs.</summary>
        public const string SetupCodePrefix = "onelink-relay:";

        /// <summary>True when the URL is OneLink's own relay (or its fallback address), not a self-hosted one.</summary>
        public static bool IsBuiltInRelay(string rawUrl)
        {
            string err;
            string norm = NormalizeAndValidateRelayUrl(rawUrl, out err);
            if (err != null) return false;
            foreach (string builtIn in new[] { AppVersion.DefaultRelayUrl, AppVersion.FallbackRelayUrl })
            {
                string e2;
                string b = NormalizeAndValidateRelayUrl(builtIn, out e2);
                if (e2 == null && string.Equals(norm, b, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        /// <summary>
        /// The relay a viewer may retry when the chosen one can't be reached: only OneLink's own relay has a
        /// backup address. A self-hosted relay never falls back, so its users and secret stay on their server.
        /// </summary>
        public static string FallbackFor(string rawUrl)
        {
            return IsBuiltInRelay(rawUrl) ? AppVersion.FallbackRelayUrl : null;
        }

        /// <summary>Builds a code like onelink-relay:d3NzOi8v... that another PC can paste to use the same relay.</summary>
        public static string BuildSetupCode(string relayUrl, string relaySecret)
        {
            string payload = (relayUrl ?? "").Trim() + "\n" + (relaySecret ?? "").Trim();
            return SetupCodePrefix + Convert.ToBase64String(Encoding.UTF8.GetBytes(payload))
                .Replace('+', '-').Replace('/', '_').TrimEnd('=');
        }

        /// <summary>Reads a setup code from BuildSetupCode. The URL comes back normalized and validated.</summary>
        public static bool TryParseSetupCode(string text, out string relayUrl, out string relaySecret, out string error)
        {
            relayUrl = null;
            relaySecret = null;
            error = null;
            string t = (text ?? "").Trim();
            if (!t.StartsWith(SetupCodePrefix, StringComparison.OrdinalIgnoreCase))
            {
                error = "This is not a OneLink relay setup code.";
                return false;
            }
            string b64 = t.Substring(SetupCodePrefix.Length).Trim().Replace('-', '+').Replace('_', '/');
            while (b64.Length % 4 != 0) b64 += "=";
            string payload;
            try { payload = Encoding.UTF8.GetString(Convert.FromBase64String(b64)); }
            catch (FormatException)
            {
                error = "The relay setup code is incomplete. Copy the whole code and try again.";
                return false;
            }
            int nl = payload.IndexOf('\n');
            string url = nl >= 0 ? payload.Substring(0, nl) : payload;
            string secret = nl >= 0 ? payload.Substring(nl + 1) : "";
            string norm = NormalizeAndValidateRelayUrl(url, out error);
            if (error != null) return false;
            for (int i = 0; i < secret.Length; i++)
            {
                if (char.IsControl(secret[i]))
                {
                    error = "The relay setup code contains an invalid secret.";
                    return false;
                }
            }
            relayUrl = norm;
            relaySecret = secret.Trim();
            return true;
        }

        /// <summary>
        /// Checks that a relay answers and accepts the secret by registering a throwaway room on it.
        /// Returns null when it works, otherwise a message for the user.
        /// </summary>
        public static async Task<string> CheckRelayAsync(string rawUrl, string relaySecret)
        {
            string err;
            string norm = NormalizeAndValidateRelayUrl(rawUrl, out err);
            if (err != null) return err;
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            using (var ws = new ClientWebSocket())
            using (var cts = new CancellationTokenSource(15000))
            {
                if (!string.IsNullOrEmpty(relaySecret))
                    ws.Options.SetRequestHeader("X-Relay-Secret", relaySecret);
                try
                {
                    await ws.ConnectAsync(BuildWsEndpoint(norm, "host", GenerateRoomToken()), cts.Token).ConfigureAwait(false);
                    byte[] buf = new byte[1024];
                    var res = await ws.ReceiveAsync(new ArraySegment<byte>(buf), cts.Token).ConfigureAwait(false);
                    string txt = res.MessageType == WebSocketMessageType.Text ? Encoding.UTF8.GetString(buf, 0, res.Count) : "";
                    try { await ws.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "check", CancellationToken.None).ConfigureAwait(false); }
                    catch { }
                    if (!txt.Contains("registered"))
                        return "The server answered, but it is not a OneLink relay.";
                    return null;
                }
                catch (OperationCanceledException)
                {
                    return "The relay did not answer within 15 seconds.";
                }
                catch (Exception ex)
                {
                    string all = ex.ToString();
                    if (all.Contains("503")) return "The relay is full right now (MAX_ROOMS). Try again later.";
                    // Some runtimes hide the HTTP status of a refused WebSocket upgrade, so ask /health whether the relay itself is up.
                    if (all.Contains("401") || IsRelayHealthy(norm)) return "The relay is online but refused the secret. Check that it matches RELAY_SECRET on the server.";
                    Exception inner = ex;
                    while (inner.InnerException != null) inner = inner.InnerException;
                    return "Could not reach the relay: " + inner.Message;
                }
            }
        }

        private static bool IsRelayHealthy(string normalizedRelayUrl)
        {
            try
            {
                var ws = new Uri(normalizedRelayUrl);
                var health = new UriBuilder(ws) { Scheme = ws.Scheme == "wss" ? "https" : "http", Path = "/health", Query = "", Fragment = "" };
                var req = (HttpWebRequest)WebRequest.Create(health.Uri);
                req.Timeout = 10000;
                using (var resp = (HttpWebResponse)req.GetResponse())
                using (var reader = new System.IO.StreamReader(resp.GetResponseStream()))
                    return resp.StatusCode == HttpStatusCode.OK && reader.ReadToEnd().Contains("\"ok\":true");
            }
            catch { return false; }
        }
    }
}
