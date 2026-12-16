using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;

namespace SecureRdpManager
{
    [DataContract]
    public class InvitePayload
    {
        [DataMember]
        public string Name { get; set; }

        [DataMember]
        public string Host { get; set; }

        [DataMember]
        public int Port { get; set; }

        [DataMember]
        public string Username { get; set; }

        [DataMember]
        public bool AdminSession { get; set; }

        [DataMember]
        public string GatewayHost { get; set; }

        [DataMember]
        public string RelayUrl { get; set; }

        [DataMember]
        public string RoomToken { get; set; }
    }

    /// <summary>
    /// Encodes and decodes password-free srdp:// share links (and legacy SRDP1: codes)
    /// so a user can share a 1-step connection link safely without ever embedding passwords.
    /// </summary>
    public static class InviteCodec
    {
        private const string LegacyPrefix = "SRDP1:";
        private const string LinkPrefix = "srdp://";

        public static bool IsShareLink(string input)
        {
            if (string.IsNullOrWhiteSpace(input)) return false;
            string t = input.Trim();
            return t.StartsWith(LinkPrefix, StringComparison.OrdinalIgnoreCase) ||
                   t.StartsWith(LegacyPrefix, StringComparison.OrdinalIgnoreCase);
        }

        public static string EncodeLink(InvitePayload payload)
        {
            if (payload == null)
                throw new ArgumentNullException("payload");

            bool hasRelay = !string.IsNullOrWhiteSpace(payload.RelayUrl) && !string.IsNullOrWhiteSpace(payload.RoomToken);
            if (!hasRelay)
            {
                var profileCheck = ToProfile(payload);
                string err = SecurityGuard.ValidateProfile(profileCheck);
                if (err != null)
                    throw new InvalidOperationException(err);
            }
            else
            {
                if (string.IsNullOrWhiteSpace(payload.Name))
                    throw new InvalidOperationException("PC Name is required.");
                string userErr = SecurityGuard.ValidateUsername(payload.Username);
                if (userErr != null)
                    throw new InvalidOperationException(userErr);
                if (!string.IsNullOrWhiteSpace(payload.Host))
                {
                    string hostErr = SecurityGuard.ValidateHost(payload.Host, "Host");
                    if (hostErr != null) throw new InvalidOperationException(hostErr);
                }
            }

            var parts = new List<string>();
            parts.Add("name=" + Uri.EscapeDataString((payload.Name ?? "Remote PC").Trim()));
            if (!string.IsNullOrWhiteSpace(payload.Host))
                parts.Add("host=" + Uri.EscapeDataString(payload.Host.Trim()));

            int port = payload.Port > 0 ? payload.Port : 3389;
            if (port != 3389)
                parts.Add("port=" + port);

            if (!string.IsNullOrWhiteSpace(payload.Username))
                parts.Add("user=" + Uri.EscapeDataString(payload.Username.Trim()));

            parts.Add("admin=" + (payload.AdminSession ? "1" : "0"));

            if (!string.IsNullOrWhiteSpace(payload.GatewayHost))
                parts.Add("gw=" + Uri.EscapeDataString(payload.GatewayHost.Trim()));

            if (hasRelay)
            {
                string relayErr;
                string normRelay = RelayHelper.NormalizeAndValidateRelayUrl(payload.RelayUrl, out relayErr);
                if (relayErr != null)
                    throw new InvalidOperationException(relayErr);
                if (!RelayHelper.IsValidRoomToken(payload.RoomToken))
                    throw new InvalidOperationException("Invalid relay room token.");

                parts.Add("relay=" + Uri.EscapeDataString(normRelay));
                parts.Add("room=" + Uri.EscapeDataString(payload.RoomToken.Trim()));
            }

            return "srdp://connect?" + string.Join("&", parts.ToArray());
        }

        public static string Encode(InvitePayload payload)
        {
            if (payload == null)
                throw new ArgumentNullException("payload");

            var profileCheck = ToProfile(payload);
            string err = SecurityGuard.ValidateProfile(profileCheck);
            if (err != null)
                throw new InvalidOperationException(err);

            var serializer = new DataContractJsonSerializer(typeof(InvitePayload));
            using (var ms = new MemoryStream())
            {
                serializer.WriteObject(ms, payload);
                return LegacyPrefix + Convert.ToBase64String(ms.ToArray());
            }
        }

        public static InvitePayload Decode(string code, out string error)
        {
            error = null;
            if (string.IsNullOrWhiteSpace(code))
            {
                error = "Share link is empty.";
                return null;
            }

            string trimmed = code.Trim();
            if (trimmed.Length > 2048)
            {
                error = "Share link is unexpectedly large.";
                return null;
            }

            if (trimmed.StartsWith(LinkPrefix, StringComparison.OrdinalIgnoreCase))
            {
                return DecodeUriLink(trimmed, out error);
            }

            if (trimmed.StartsWith(LegacyPrefix, StringComparison.OrdinalIgnoreCase))
            {
                return DecodeLegacyCode(trimmed, out error);
            }

            error = "Unrecognized share link. Expected a link starting with 'srdp://' or 'SRDP1:'.";
            return null;
        }

        private static InvitePayload DecodeUriLink(string link, out string error)
        {
            error = null;
            try
            {
                Uri uri;
                if (!Uri.TryCreate(link, UriKind.Absolute, out uri))
                {
                    error = "Malformed srdp:// link.";
                    return null;
                }

                string query = uri.Query;
                if (string.IsNullOrEmpty(query) || query.Length < 2)
                {
                    error = "Share link is missing connection parameters.";
                    return null;
                }

                var payload = new InvitePayload
                {
                    Port = 3389,
                    AdminSession = true
                };

                string[] pairs = query.TrimStart('?').Split('&');
                foreach (string pair in pairs)
                {
                    if (string.IsNullOrEmpty(pair)) continue;
                    int eq = pair.IndexOf('=');
                    if (eq <= 0) continue;

                    string k = Uri.UnescapeDataString(pair.Substring(0, eq)).Trim().ToLowerInvariant();
                    string v = Uri.UnescapeDataString(pair.Substring(eq + 1)).Trim();

                    if (k == "password" || k == "pass" || k == "pwd")
                    {
                        error = "Security policy: share links must never contain passwords.";
                        return null;
                    }

                    switch (k)
                    {
                        case "name":
                            payload.Name = v;
                            break;
                        case "host":
                            payload.Host = v;
                            break;
                        case "port":
                            int p;
                            if (!int.TryParse(v, out p))
                            {
                                error = "Invalid port in share link.";
                                return null;
                            }
                            payload.Port = p;
                            break;
                        case "user":
                            payload.Username = v;
                            break;
                        case "admin":
                            payload.AdminSession = (v != "0" && !string.Equals(v, "false", StringComparison.OrdinalIgnoreCase));
                            break;
                        case "gw":
                            payload.GatewayHost = v;
                            break;
                        case "relay":
                            payload.RelayUrl = v;
                            break;
                        case "room":
                            payload.RoomToken = v;
                            break;
                    }
                }

                if (!string.IsNullOrWhiteSpace(payload.RelayUrl) || !string.IsNullOrWhiteSpace(payload.RoomToken))
                {
                    string relayErr;
                    string normRelay = RelayHelper.NormalizeAndValidateRelayUrl(payload.RelayUrl, out relayErr);
                    if (relayErr != null)
                    {
                        error = "Invalid relay in share link: " + relayErr;
                        return null;
                    }
                    if (!RelayHelper.IsValidRoomToken(payload.RoomToken))
                    {
                        error = "Invalid relay room token in share link.";
                        return null;
                    }
                    payload.RelayUrl = normRelay;
                }

                bool hasRelay = !string.IsNullOrWhiteSpace(payload.RelayUrl) && !string.IsNullOrWhiteSpace(payload.RoomToken);
                if (string.IsNullOrWhiteSpace(payload.Name))
                    payload.Name = string.IsNullOrWhiteSpace(payload.Host) ? "Remote PC" : payload.Host;

                if (hasRelay)
                {
                    string userErr = SecurityGuard.ValidateUsername(payload.Username);
                    if (userErr != null) { error = "Share link rejected: " + userErr; return null; }
                    if (!string.IsNullOrWhiteSpace(payload.Host))
                    {
                        string hErr = SecurityGuard.ValidateHost(payload.Host, "Host");
                        if (hErr != null) { error = "Share link rejected: " + hErr; return null; }
                    }
                }
                else
                {
                    var profile = ToProfile(payload);
                    string valErr = SecurityGuard.ValidateProfile(profile);
                    if (valErr != null)
                    {
                        error = "Share link rejected by security validation: " + valErr;
                        return null;
                    }
                }

                return payload;
            }
            catch (Exception ex)
            {
                error = "Invalid share link: " + ex.Message;
                return null;
            }
        }

        private static InvitePayload DecodeLegacyCode(string trimmed, out string error)
        {
            error = null;
            try
            {
                string b64 = trimmed.Substring(LegacyPrefix.Length);
                byte[] jsonBytes = Convert.FromBase64String(b64);

                var serializer = new DataContractJsonSerializer(typeof(InvitePayload));
                InvitePayload payload;
                using (var ms = new MemoryStream(jsonBytes))
                {
                    payload = serializer.ReadObject(ms) as InvitePayload;
                }

                if (payload == null)
                {
                    error = "Could not parse invite payload.";
                    return null;
                }

                if (payload.Port == 0)
                    payload.Port = 3389;

                var profile = ToProfile(payload);
                string valErr = SecurityGuard.ValidateProfile(profile);
                if (valErr != null)
                {
                    error = "Invite rejected by security validation: " + valErr;
                    return null;
                }

                return payload;
            }
            catch (Exception ex)
            {
                error = "Invalid invite code: " + ex.Message;
                return null;
            }
        }

        public static ConnectionProfile ToProfile(InvitePayload payload)
        {
            bool hasGw = !string.IsNullOrWhiteSpace(payload.GatewayHost);
            return new ConnectionProfile
            {
                Name = string.IsNullOrWhiteSpace(payload.Name) ? "Remote PC" : payload.Name.Trim(),
                Host = (payload.Host ?? "").Trim(),
                Port = payload.Port > 0 ? payload.Port : 3389,
                Username = (payload.Username ?? "").Trim(),
                AdminSession = payload.AdminSession,
                RequireNla = true,
                CertVerification = CertVerificationMode.Strict,
                UseRdGateway = hasGw,
                GatewayHost = hasGw ? payload.GatewayHost.Trim() : "",
                AllowClipboard = false,
                AllowLocalDrives = false
            };
        }
    }
}
