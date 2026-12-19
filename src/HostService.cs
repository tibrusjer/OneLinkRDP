using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace SecureRdpManager
{
    /// <summary>
    /// Opt-in "OneLink Remote Access Helper" Windows service (see HostAgent.cs for the overall design).
    /// The service itself never talks to the network: it keeps one desktop agent running as SYSTEM in the
    /// active console session, and generates Ctrl+Alt+Del when that agent asks for it.
    /// </summary>
    public static class HostServiceManager
    {
        public const string ServiceName = "OneLinkRemote";
        public const string DisplayName = "OneLink Remote Access Helper";
        private const string Description =
            "Lets OneLink remote sessions you allow see and use admin (UAC) prompts and the lock screen. " +
            "Only active while OneLink is open and sharing, unless unattended access is turned on.";

        private const string PolicyKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
        private const string OurKey = @"SOFTWARE\OneLink";

        // Exit codes of --install-service / --uninstall-service
        public const int ExitOk = 0;
        public const int ExitNotAdmin = 10;
        public const int ExitCopyFailed = 11;
        public const int ExitScFailed = 12;
        public const int ExitStartFailed = 13;
        public const int ExitCancelled = 14;
        public const int ExitConfigFailed = 15;
        public const int ExitBadArguments = 16;

        public static string InstallDir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "OneLink"); }
        }

        public static string InstalledExe { get { return Path.Combine(InstallDir, "OneLinkRDP.exe"); } }

        public static bool IsInstalled()
        {
            try
            {
                foreach (ServiceController sc in ServiceController.GetServices())
                {
                    using (sc)
                    {
                        if (string.Equals(sc.ServiceName, ServiceName, StringComparison.OrdinalIgnoreCase)) return true;
                    }
                }
            }
            catch { }
            return false;
        }

        public static bool IsRunning()
        {
            try
            {
                using (var sc = new ServiceController(ServiceName))
                    return sc.Status == ServiceControllerStatus.Running;
            }
            catch { return false; }
        }

        // ------------------------------------------------------------ from the (non-admin) OneLink window

        /// <summary>Runs this exe elevated with --install-service. Shows the UAC prompt. Returns null on success.</summary>
        public static Task<string> RequestInstallAsync()
        {
            return RunElevatedAsync("--install-service");
        }

        public static Task<string> RequestUninstallAsync()
        {
            return RunElevatedAsync("--uninstall-service");
        }

        /// <summary>
        /// Turns on unattended access, or changes its password: runs this exe elevated, which asks for the password
        /// itself, saves it, and installs or updates the helper. Returns null on success, "Cancelled." if the user
        /// backed out.
        /// </summary>
        public static Task<string> RequestUnattendedSetupAsync(string partnerId, string relayUrl, string relaySecret)
        {
            return RunElevatedAsync("--unattended-setup " + RemoteProtocol.NormalizeDigits(partnerId) + " " +
                ToArg(relayUrl) + " " + ToArg(relaySecret));
        }

        public static Task<string> RequestUnattendedOffAsync()
        {
            return RunElevatedAsync("--unattended-off");
        }

        /// <summary>Adds the Windows Firewall rule that lets other PCs reach the relay hosted in this app (UAC prompt).</summary>
        public static Task<string> RequestRelayFirewallAsync(int port)
        {
            return RunElevatedAsync("--relay-firewall " + port.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }

        /// <summary>Installs a virtual monitor for a PC without one (UAC prompt).</summary>
        public static Task<string> RequestVirtualDisplayAsync()
        {
            return RunElevatedAsync("--virtual-display");
        }

        /// <summary>Elevated: "--virtual-display" installs the Virtual Display Driver.</summary>
        public static int VirtualDisplayElevated()
        {
            if (!IsAdmin()) return ExitNotAdmin;
            return VirtualDisplay.Install() == null ? ExitOk : ExitConfigFailed;
        }

        /// <summary>Elevated: "--relay-firewall port" adds or replaces the rule for this exe and port.</summary>
        public static int RelayFirewallElevated(string[] args)
        {
            if (!IsAdmin()) return ExitNotAdmin;
            int port;
            if (args.Length < 2 || !int.TryParse(args[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out port) ||
                port < 1 || port > 65535)
                return ExitBadArguments;
            string self = Process.GetCurrentProcess().MainModule.FileName;
            return RelayHosting.AddFirewallRuleElevated(port, self) == 0 ? ExitOk : ExitConfigFailed;
        }

        // Base64 so URLs and secrets survive the command line unchanged ("-" stands for empty).
        private static string ToArg(string value)
        {
            return string.IsNullOrEmpty(value) ? "-" : Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(value));
        }

        private static string FromArg(string arg)
        {
            if (string.IsNullOrEmpty(arg) || arg == "-") return "";
            return System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(arg));
        }

        private static Task<string> RunElevatedAsync(string arg)
        {
            return Task.Run(() =>
            {
                try
                {
                    string self = Process.GetCurrentProcess().MainModule.FileName;
                    var psi = new ProcessStartInfo(self, arg) { UseShellExecute = true, Verb = "runas" };
                    using (Process p = Process.Start(psi))
                    {
                        if (p == null) return "Could not start the installer.";
                        if (!p.WaitForExit(600000)) return "The installer did not finish in time.";
                        switch (p.ExitCode)
                        {
                            case ExitOk: return null;
                            case ExitNotAdmin: return "Administrator rights are needed.";
                            case ExitCopyFailed: return "Could not copy OneLink to " + InstallDir + ".";
                            case ExitScFailed: return "Windows refused to register the service.";
                            case ExitStartFailed: return "The service was installed but did not start.";
                            case ExitCancelled: return "Cancelled.";
                            case ExitConfigFailed: return arg.StartsWith("--relay-firewall") ? "Windows Firewall refused the rule."
                                : arg.StartsWith("--virtual-display") ? "Could not install the virtual screen driver."
                                : "Could not save the unattended access settings.";
                            case ExitBadArguments: return "OneLink passed the helper invalid settings.";
                            default: return "The installer failed (code " + p.ExitCode + ").";
                        }
                    }
                }
                catch (Win32Exception ex)
                {
                    if (ex.NativeErrorCode == 1223) return "Cancelled."; // user said No to UAC
                    return ex.Message;
                }
                catch (Exception ex)
                {
                    return ex.Message;
                }
            });
        }

        // ------------------------------------------------------------ elevated: --install-service

        private static bool IsAdmin()
        {
            using (var id = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }

        public static int InstallElevated()
        {
            if (!IsAdmin()) return ExitNotAdmin;

            StopService();

            // The service runs as SYSTEM, so its exe must live where only admins can write (Program Files),
            // never in Downloads next to the portable copy.
            try
            {
                string self = Process.GetCurrentProcess().MainModule.FileName;
                Directory.CreateDirectory(InstallDir);
                if (!string.Equals(Path.GetFullPath(self), Path.GetFullPath(InstalledExe), StringComparison.OrdinalIgnoreCase))
                {
                    bool copied = false;
                    for (int i = 0; i < 20 && !copied; i++)
                    {
                        try { File.Copy(self, InstalledExe, true); copied = true; }
                        catch (IOException) { Thread.Sleep(500); } // old agent still exiting
                    }
                    if (!copied) return ExitCopyFailed;
                }
            }
            catch { return ExitCopyFailed; }

            string binPath = "\\\"" + InstalledExe + "\\\" --service";
            int rc = IsInstalled()
                ? Sc("config " + ServiceName + " binPath= \"" + binPath + "\" start= auto")
                : Sc("create " + ServiceName + " binPath= \"" + binPath + "\" start= auto DisplayName= \"" + DisplayName + "\"");
            if (rc != 0) return ExitScFailed;
            Sc("description " + ServiceName + " \"" + Description + "\"");
            Sc("failure " + ServiceName + " reset= 86400 actions= restart/5000/restart/5000/restart/60000");

            EnableSoftwareSas();

            try
            {
                using (var sc = new ServiceController(ServiceName))
                {
                    sc.Start();
                    sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(20));
                }
            }
            catch { return ExitStartFailed; }
            return ExitOk;
        }

        /// <summary>Elevated: "--unattended-setup partnerId relayB64 secretB64".</summary>
        public static int UnattendedSetupElevated(string[] args)
        {
            if (!IsAdmin()) return ExitNotAdmin;
            string partnerId, relayUrl, relaySecret;
            try
            {
                partnerId = args[1];
                relayUrl = FromArg(args[2]);
                relaySecret = args.Length > 3 ? FromArg(args[3]) : "";
            }
            catch { return ExitBadArguments; }

            UnattendedConfig existing = UnattendedConfig.TryLoad();
            byte[] totp;
            string password = UnattendedSetupWindow.Ask(partnerId, existing != null,
                existing != null && RemoteProtocol.NormalizeDigits(existing.PartnerId) == RemoteProtocol.NormalizeDigits(partnerId) ? existing.TotpSecret : null,
                out totp);
            if (password == null) return ExitCancelled;

            try
            {
                UnattendedConfig cfg = UnattendedConfig.Create(partnerId, relayUrl, relaySecret, password);
                cfg.TotpSecret = totp;
                cfg.Save();
            }
            catch (ArgumentException) { return ExitBadArguments; }
            catch { return ExitConfigFailed; }

            // Installs the helper if needed (or updates it to this version) and restarts it, so the agent loads
            // the new password and starts hosting.
            int rc = InstallElevated();
            if (rc != ExitOk && rc != ExitStartFailed) UnattendedConfig.Delete(); // don't leave a password without a helper
            return rc;
        }

        /// <summary>Elevated: "--unattended-off". Keeps the helper for UAC prompts and the lock screen.</summary>
        public static int UnattendedOffElevated()
        {
            if (!IsAdmin()) return ExitNotAdmin;
            UnattendedConfig.Delete();
            if (IsInstalled())
            {
                StopService();
                try
                {
                    using (var sc = new ServiceController(ServiceName))
                    {
                        sc.Start();
                        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(20));
                    }
                }
                catch { return ExitStartFailed; }
            }
            return ExitOk;
        }

        public static int UninstallElevated()
        {
            if (!IsAdmin()) return ExitNotAdmin;
            StopService();
            UnattendedConfig.Delete(); // no helper, no unattended access
            try { File.Delete(ConnectionLog.UnattendedLogPath); } catch { } // so the folder can go too
            SafeModeRestart.Unregister();
            if (IsInstalled() && Sc("delete " + ServiceName) != 0) return ExitScFailed;
            RestoreSoftwareSas();

            for (int i = 0; i < 20; i++)
            {
                try
                {
                    if (File.Exists(InstalledExe)) File.Delete(InstalledExe);
                    if (Directory.Exists(InstallDir) && Directory.GetFileSystemEntries(InstallDir).Length == 0)
                        Directory.Delete(InstallDir);
                    break;
                }
                catch (IOException) { Thread.Sleep(500); }
                catch (UnauthorizedAccessException) { Thread.Sleep(500); }
            }
            return ExitOk;
        }

        private static void StopService()
        {
            try
            {
                using (var sc = new ServiceController(ServiceName))
                {
                    if (sc.Status != ServiceControllerStatus.Stopped)
                    {
                        sc.Stop();
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20));
                    }
                }
            }
            catch { }
        }

        private static int Sc(string args)
        {
            string sc = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "sc.exe");
            var psi = new ProcessStartInfo(sc, args) { UseShellExecute = false, CreateNoWindow = true };
            using (Process p = Process.Start(psi))
            {
                p.WaitForExit(30000);
                return p.HasExited ? p.ExitCode : -1;
            }
        }

        /// <summary>
        /// SendSAS (Ctrl+Alt+Del) only works when policy allows services to generate it. Turn that on if it is
        /// off, and remember that we did so uninstall can put it back.
        /// </summary>
        private static void EnableSoftwareSas()
        {
            try
            {
                using (var policy = Registry.LocalMachine.CreateSubKey(PolicyKey))
                {
                    object v = policy.GetValue("SoftwareSASGeneration");
                    int current = v is int ? (int)v : 0;
                    if (current == 1 || current == 3) return;
                    policy.SetValue("SoftwareSASGeneration", current == 2 ? 3 : 1, RegistryValueKind.DWord);
                    using (var ours = Registry.LocalMachine.CreateSubKey(OurKey))
                        ours.SetValue("SoftwareSASGenerationBefore", v == null ? -1 : current, RegistryValueKind.DWord);
                }
            }
            catch { }
        }

        private static void RestoreSoftwareSas()
        {
            try
            {
                using (var ours = Registry.LocalMachine.OpenSubKey(OurKey, true))
                {
                    if (ours == null) return;
                    object before = ours.GetValue("SoftwareSASGenerationBefore");
                    if (before is int)
                    {
                        using (var policy = Registry.LocalMachine.CreateSubKey(PolicyKey))
                        {
                            if ((int)before < 0) policy.DeleteValue("SoftwareSASGeneration", false);
                            else policy.SetValue("SoftwareSASGeneration", (int)before, RegistryValueKind.DWord);
                        }
                    }
                }
                Registry.LocalMachine.DeleteSubKeyTree(OurKey, false);
            }
            catch { }
        }
    }

    /// <summary>"OneLinkRDP.exe --service": the Windows service body.</summary>
    public sealed class OneLinkHostService : ServiceBase
    {
        [DllImport("kernel32.dll")]
        private static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr token);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("sas.dll")]
        private static extern void SendSAS(bool asUser);

        private readonly object _lock = new object();
        private Timer _timer;
        private Process _agent;
        private int _agentSession = -1;
        private EventWaitHandle _sasEvent;
        private string _sasEventName;
        private volatile bool _stopping;

        public OneLinkHostService()
        {
            ServiceName = HostServiceManager.ServiceName;
            CanStop = true;
            CanHandleSessionChangeEvent = true;
            AutoLog = false;
        }

        public static int RunService()
        {
            ServiceBase.Run(new OneLinkHostService());
            return 0;
        }

        protected override void OnStart(string[] args)
        {
            _stopping = false;
            // Unguessable name and SYSTEM-only ACL: only our own agent can ask for Ctrl+Alt+Del.
            _sasEventName = @"Global\OneLinkSAS-" + Guid.NewGuid().ToString("N");
            var sec = new EventWaitHandleSecurity();
            sec.AddAccessRule(new EventWaitHandleAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                EventWaitHandleRights.FullControl, AccessControlType.Allow));
            bool created;
            _sasEvent = new EventWaitHandle(false, EventResetMode.AutoReset, _sasEventName, out created, sec);
            var sasThread = new Thread(SasLoop) { IsBackground = true, Name = "OneLink SAS" };
            sasThread.Start();

            // A Safe Mode restart is for one boot only: undo it now, so the next restart is normal Windows again.
            try { SafeModeRestart.ClearIfPending(); } catch { }

            _timer = new Timer(_ => EnsureAgent(), null, 0, 3000);
        }

        protected override void OnSessionChange(SessionChangeDescription changeDescription)
        {
            ThreadPool.QueueUserWorkItem(_ => EnsureAgent());
        }

        protected override void OnStop()
        {
            _stopping = true;
            if (_timer != null) { _timer.Dispose(); _timer = null; }
            lock (_lock) KillAgent();
            if (_sasEvent != null) { try { _sasEvent.Set(); } catch { } }
        }

        private void SasLoop()
        {
            while (!_stopping)
            {
                try { _sasEvent.WaitOne(); } catch { return; }
                if (_stopping) return;
                try { SendSAS(false); } catch { }
                Thread.Sleep(1000);
            }
        }

        /// <summary>Keeps exactly one agent running in the active console session while someone is signed in.</summary>
        private void EnsureAgent()
        {
            lock (_lock)
            {
                if (_stopping) return;
                uint console = WTSGetActiveConsoleSessionId();
                if (console == 0xFFFFFFFF) { KillAgent(); return; }

                if (_agent != null)
                {
                    bool alive;
                    try { alive = !_agent.HasExited; } catch { alive = false; }
                    if (alive && _agentSession == (int)console) return;
                    KillAgent();
                }

                // Normally only while someone is signed in. With unattended access on, also at the sign-in screen.
                IntPtr userToken;
                if (WTSQueryUserToken(console, out userToken)) CloseHandle(userToken);
                else if (!UnattendedConfig.Exists()) return;

                try
                {
                    string exe = Process.GetCurrentProcess().MainModule.FileName;
                    string cmd = "\"" + exe + "\" --desktop-agent --parent " + Process.GetCurrentProcess().Id +
                                 " --sas-event " + _sasEventName;
                    int pid = SessionProcessLauncher.LaunchAsSystemInSession(console, exe, cmd);
                    _agent = Process.GetProcessById(pid);
                    _agentSession = (int)console;
                }
                catch
                {
                    _agent = null; // retried by the timer
                }
            }
        }

        private void KillAgent()
        {
            if (_agent == null) return;
            try { if (!_agent.HasExited) _agent.Kill(); } catch { }
            try { _agent.Dispose(); } catch { }
            _agent = null;
            _agentSession = -1;
        }
    }

    /// <summary>Starts a process with this (SYSTEM) process's token in another session's interactive desktop.</summary>
    internal static class SessionProcessLauncher
    {
        private const uint TOKEN_ASSIGN_PRIMARY = 0x0001, TOKEN_DUPLICATE = 0x0002, TOKEN_QUERY = 0x0008,
            TOKEN_ADJUST_DEFAULT = 0x0080, TOKEN_ADJUST_SESSIONID = 0x0100;
        private const uint MAXIMUM_ALLOWED = 0x02000000;
        private const int SecurityImpersonation = 2, TokenPrimary = 1, TokenSessionId = 12;
        private const uint CREATE_NO_WINDOW = 0x08000000;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFO
        {
            public int cb;
            public string lpReserved, lpDesktop, lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2;
            public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess, hThread;
            public int dwProcessId, dwThreadId;
        }

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attributes, int impersonationLevel,
            int tokenType, out IntPtr newToken);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool SetTokenInformation(IntPtr token, int infoClass, ref uint info, int length);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CreateProcessAsUser(IntPtr token, string applicationName, string commandLine,
            IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles, uint creationFlags,
            IntPtr environment, string currentDirectory, ref STARTUPINFO startupInfo, out PROCESS_INFORMATION processInfo);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        public static int LaunchAsSystemInSession(uint sessionId, string exe, string commandLine)
        {
            IntPtr token = IntPtr.Zero, primary = IntPtr.Zero;
            try
            {
                if (!OpenProcessToken(GetCurrentProcess(),
                        TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID, out token))
                    throw new Win32Exception();
                if (!DuplicateTokenEx(token, MAXIMUM_ALLOWED, IntPtr.Zero, SecurityImpersonation, TokenPrimary, out primary))
                    throw new Win32Exception();
                uint sid = sessionId;
                if (!SetTokenInformation(primary, TokenSessionId, ref sid, 4))
                    throw new Win32Exception();

                var si = new STARTUPINFO();
                si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                si.lpDesktop = @"winsta0\default";
                PROCESS_INFORMATION pi;
                if (!CreateProcessAsUser(primary, exe, commandLine, IntPtr.Zero, IntPtr.Zero, false, CREATE_NO_WINDOW,
                        IntPtr.Zero, Path.GetDirectoryName(exe), ref si, out pi))
                    throw new Win32Exception();
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                return pi.dwProcessId;
            }
            finally
            {
                if (primary != IntPtr.Zero) CloseHandle(primary);
                if (token != IntPtr.Zero) CloseHandle(token);
            }
        }
    }
}
