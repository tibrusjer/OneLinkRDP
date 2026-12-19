using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace SecureRdpManager
{
    // =====================================================================================================
    // Unattended access
    //
    // An administrator sets a permanent password (at least 8 characters, with a letter or symbol so it can't
    // be mistaken for a PIN). The helper service then keeps a desktop agent running in the console session
    // even when nobody is signed in, and that agent stays connected to the relay with the PC's Partner ID.
    // A viewer who types the password instead of the PIN gets in without a consent prompt: at the sign-in
    // screen after a reboot, on the lock screen, or while someone is using the PC.
    //
    // Security:
    //  * Turning it on, changing the password and turning it off all need administrator rights (UAC).
    //  * The password itself is never stored. The config holds the SPAKE2 scalar derived from it (PBKDF2,
    //    salted with the Partner ID), in Program Files\OneLink, readable by SYSTEM and Administrators only.
    //  * The scalar is domain-separated from PIN scalars, so the password never works as a PIN or back.
    //  * Same SPAKE2 handshake, encryption, replay protection and relay lockouts as PIN sessions, plus its
    //    own host-side wrong-password limiter.
    // =====================================================================================================

    /// <summary>The unattended-access settings the helper service and desktop agent read.</summary>
    public sealed class UnattendedConfig
    {
        public string PartnerId;
        public string RelayUrl;
        public string RelaySecret;
        public BigInteger Scalar;
        /// <summary>Optional authenticator-app secret (RFC 6238). Null = password only.</summary>
        public byte[] TotpSecret;

        public const string FileName = "unattended.json";

        /// <summary>Program Files\OneLink, next to the helper's exe (same folder as HostServiceManager.InstallDir).</summary>
        public static string Folder
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "OneLink"); }
        }

        public static string FilePath
        {
            get { return Path.Combine(Folder, FileName); }
        }

        /// <summary>Whether unattended access is on. Works for normal users too (they can't read the file).</summary>
        public static bool Exists()
        {
            try { return File.Exists(FilePath); } catch { return false; }
        }

        public static UnattendedConfig Create(string partnerId, string relayUrl, string relaySecret, string password)
        {
            string err = RemoteProtocol.ValidateUnattendedPassword(password);
            if (err != null) throw new ArgumentException(err);
            string id = RemoteProtocol.NormalizeDigits(partnerId);
            if (id.Length != 9) throw new ArgumentException("Partner ID must be 9 digits.");
            string relayErr;
            string relay = RelayHelper.NormalizeAndValidateRelayUrl(relayUrl, out relayErr);
            if (relayErr != null) throw new ArgumentException(relayErr);
            return new UnattendedConfig
            {
                PartnerId = id,
                RelayUrl = relay,
                RelaySecret = (relaySecret ?? "").Trim(),
                Scalar = RemoteHandshake.DeriveUnattendedScalar(id, password)
            };
        }

        public string ToJson()
        {
            var d = new Dictionary<string, object>();
            d["version"] = 1;
            d["partnerId"] = PartnerId;
            d["relayUrl"] = RelayUrl;
            d["relaySecret"] = RelaySecret ?? "";
            d["scalar"] = Scalar.ToString("x", CultureInfo.InvariantCulture);
            if (TotpSecret != null) d["totp"] = Totp.ToBase32(TotpSecret);
            return new JavaScriptSerializer().Serialize(d);
        }

        /// <summary>Parses a config. Returns null for anything malformed.</summary>
        public static UnattendedConfig FromJson(string json)
        {
            try
            {
                var d = new JavaScriptSerializer().DeserializeObject(json) as Dictionary<string, object>;
                if (d == null) return null;
                string id = RemoteProtocol.NormalizeDigits(AgentProtocol.Str(d, "partnerId"));
                string relayErr;
                string relay = RelayHelper.NormalizeAndValidateRelayUrl(AgentProtocol.Str(d, "relayUrl"), out relayErr);
                string hex = AgentProtocol.Str(d, "scalar");
                if (id.Length != 9 || relayErr != null || string.IsNullOrEmpty(hex) || hex.Length > 80) return null;
                // Leading 0 keeps BigInteger.Parse from reading the hex as negative.
                BigInteger scalar = BigInteger.Parse("0" + hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                if (scalar.Sign <= 0) return null;
                byte[] totp = null;
                string totpText = AgentProtocol.Str(d, "totp");
                if (!string.IsNullOrEmpty(totpText))
                {
                    totp = Totp.FromBase32(totpText);
                    if (totp == null || totp.Length < 10) return null; // corrupt second factor: fail closed
                }
                return new UnattendedConfig
                {
                    PartnerId = id,
                    RelayUrl = relay,
                    RelaySecret = AgentProtocol.Str(d, "relaySecret") ?? "",
                    Scalar = scalar,
                    TotpSecret = totp
                };
            }
            catch { return null; }
        }

        /// <summary>Reads the config (needs SYSTEM or an administrator). Null if unattended access is off.</summary>
        public static UnattendedConfig TryLoad()
        {
            try
            {
                if (!File.Exists(FilePath)) return null;
                return FromJson(File.ReadAllText(FilePath, Encoding.UTF8));
            }
            catch { return null; }
        }

        /// <summary>Elevated: writes the config so only SYSTEM and Administrators can read or change it.</summary>
        public void Save()
        {
            Directory.CreateDirectory(Folder);
            string tmp = FilePath + ".tmp";
            if (File.Exists(tmp)) File.Delete(tmp);

            var sec = new FileSecurity();
            sec.SetAccessRuleProtection(true, false); // no inherited "Users: read"
            // Owner is Administrators, never the signing-in user, so a non-elevated process can't re-grant itself access.
            sec.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl, AccessControlType.Allow));

            byte[] body = Encoding.UTF8.GetBytes(ToJson());
            using (var fs = new FileStream(tmp, FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None, sec))
                fs.Write(body, 0, body.Length);
            if (File.Exists(FilePath)) File.Replace(tmp, FilePath, null);
            else File.Move(tmp, FilePath);
        }

        /// <summary>Elevated: turns unattended access off.</summary>
        public static void Delete()
        {
            try { if (File.Exists(FilePath)) File.Delete(FilePath); } catch { }
        }
    }

    /// <summary>
    /// Runs inside the SYSTEM desktop agent: one always-on host for the configured Partner ID. Reconnects to the
    /// relay by itself, and lets the OneLink window add its session PIN to the same relay room (the relay allows
    /// one host per room), so PIN and password both work at the same time.
    /// </summary>
    public sealed class UnattendedHost : IDisposable
    {
        [DllImport("userenv.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool GetUserProfileDirectory(IntPtr token, StringBuilder path, ref int size);

        private readonly UnattendedConfig _config;
        private readonly ScreenHostEngine _engine;
        private readonly CancellationTokenSource _cts = new CancellationTokenSource();
        private volatile SessionUser _user;

        /// <summary>Raised on a background thread for every status line, so the agent can log or forward it.</summary>
        public event Action<string> StatusChanged;

        internal UnattendedHost(UnattendedConfig config, Func<bool> secureAttention)
        {
            _config = config;
            _engine = new ScreenHostEngine(config.RelayUrl, config.PartnerId, null, config.RelaySecret, null,
                Path.Combine(Path.GetTempPath(), "OneLink Received"), BeginFileAccess, config.Scalar);
            _engine.SecureAttentionHandler = secureAttention;
            _engine.RestartHandler = RestartPc;
            _engine.SafeModeRestartHandler = () =>
            {
                string error = SafeModeRestart.Restart();
                if (error == null) Log("restart-safe-mode", "The remote viewer", 0);
                return error;
            };
            _engine.VirtualDisplayHandler = VirtualDisplay.Install;
            _engine.UnattendedTotpSecret = config.TotpSecret;
            // The command prompt runs as the signed-in user, never as SYSTEM; at the sign-in screen there is none.
            _engine.ShellFactory = () =>
            {
                SessionUser u = _user;
                if (u == null) return null;
                string profile = ReceiveFolderFor(u.Token);
                if (profile != null) profile = Path.GetDirectoryName(Path.GetDirectoryName(profile)); // ...\Downloads\OneLink Received -> profile
                return PipeShell.StartAsUser(u.Token, profile);
            };
            _engine.StatusChanged += text => { var h = StatusChanged; if (h != null) h(text); };

            // Audit trail of unattended sessions, readable by users, written only by SYSTEM
            DateTime connectedAt = DateTime.MinValue;
            string viewer = null;
            bool unattendedViewer = false;
            _engine.ViewerConnected += name =>
            {
                connectedAt = DateTime.UtcNow;
                viewer = name;
                unattendedViewer = _engine.IsViewerUnattended;
                if (unattendedViewer) Log("connected", name, 0);
            };
            _engine.ViewerDisconnected += () =>
            {
                if (unattendedViewer) Log("ended", viewer, (int)(DateTime.UtcNow - connectedAt).TotalSeconds);
                unattendedViewer = false;
            };
            _engine.WrongCredential += kind => { if (kind == CredentialKind.UnattendedPassword) Log("wrong-credential", null, 0); };
        }

        public ScreenHostEngine Engine { get { return _engine; } }

        private static void Log(string ev, string peer, int seconds)
        {
            ConnectionLog.Append(ConnectionLog.UnattendedLogPath, new ConnectionLogEntry
            {
                Utc = DateTime.UtcNow,
                Direction = "in",
                Peer = peer,
                Via = "password",
                Event = ev,
                Seconds = seconds
            });
        }

        /// <summary>Restarts Windows in 5 seconds (time for the viewer to get the notice). We run as SYSTEM.</summary>
        private static bool RestartPc()
        {
            try
            {
                string exe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "shutdown.exe");
                var psi = new System.Diagnostics.ProcessStartInfo(exe, "/r /t 5 /d p:0:0 /c \"Restart requested by a OneLink remote session.\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                using (var p = System.Diagnostics.Process.Start(psi))
                {
                    p.WaitForExit(10000);
                    bool ok = p.HasExited && p.ExitCode == 0;
                    if (ok) Log("restart", "The remote viewer", 0);
                    return ok;
                }
            }
            catch { return false; }
        }
        public string PartnerId { get { return _config.PartnerId; } }

        public bool Serves(string partnerId)
        {
            return RemoteProtocol.NormalizeDigits(partnerId) == _config.PartnerId;
        }

        /// <summary>Starts the keep-connected loop.</summary>
        public void Start()
        {
            var token = _cts.Token;
            Task.Run(() => KeepConnectedAsync(token));
        }

        private async Task KeepConnectedAsync(CancellationToken token)
        {
            int delayMs = 2000;
            while (!token.IsCancellationRequested)
            {
                if (!_engine.IsRunning)
                {
                    try
                    {
                        await _engine.StartAsync().ConfigureAwait(false);
                        delayMs = 2000;
                    }
                    catch
                    {
                        // Relay down, no network yet after boot, or the relay still holds our old room: back off.
                        delayMs = Math.Min(delayMs * 2, 60000);
                    }
                }
                try { await Task.Delay(_engine.IsRunning ? 3000 : delayMs, token).ConfigureAwait(false); }
                catch (TaskCanceledException) { return; }
            }
        }

        /// <summary>The agent calls this once someone signs in, so received files go to their Downloads folder.</summary>
        internal void SetUser(SessionUser user)
        {
            _user = user;
            string folder = ReceiveFolderFor(user.Token);
            if (folder != null) _engine.ReceiveFolder = folder;
        }

        private static string ReceiveFolderFor(IntPtr token)
        {
            if (token == IntPtr.Zero) return null;
            var sb = new StringBuilder(260);
            int size = sb.Capacity;
            if (!GetUserProfileDirectory(token, sb, ref size)) return null;
            return Path.Combine(Path.Combine(sb.ToString(), "Downloads"), "OneLink Received");
        }

        /// <summary>
        /// File transfer runs as the signed-in user. At the sign-in screen there is nobody to run it as, so it's
        /// refused rather than done as SYSTEM.
        /// </summary>
        private IDisposable BeginFileAccess()
        {
            SessionUser u = _user;
            if (u == null) throw new InvalidOperationException("Nobody is signed in to the remote PC yet, so files can't be transferred.");
            return u.Impersonate();
        }

        public void Dispose()
        {
            _cts.Cancel();
            try { _engine.Dispose(); } catch { }
        }
    }
}
