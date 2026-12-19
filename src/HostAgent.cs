using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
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
    // Admin prompts (UAC) and the lock screen
    //
    // A normal program can't see or click the secure desktop (UAC prompts, lock screen, Ctrl+Alt+Del
    // screen) and Windows drops its input to elevated windows. When the user opts in, the "OneLink Remote
    // Access Helper" service (HostService.cs) starts a *desktop agent* in the signed-in user's session:
    // the same exe, running as SYSTEM, with "--desktop-agent".
    //
    // While OneLink is open and sharing, the window hands hosting to the agent over a local named pipe.
    // The agent runs the very same ScreenHostEngine (relay connection, SPAKE2 PIN check, encryption,
    // capture, input), but its capture and input threads follow whichever desktop is showing.
    //
    // Security:
    //  * Only the signed-in user and SYSTEM can open the pipe; network clients are denied, and the client
    //    process must be in the same Windows session.
    //  * The agent only hosts while the OneLink window that asked for it stays connected. Closing OneLink,
    //    "Stop Sharing" or a new PIN ends hosting, exactly like today.
    //  * Viewers still need the Partner ID + PIN and pass the same SPAKE2 check, lockouts and consent prompt.
    //  * File transfer runs while impersonating the signed-in user, so nothing is read or written as SYSTEM.
    // =====================================================================================================

    /// <summary>
    /// Keeps the calling thread attached to the desktop that currently receives input (Default, or Winlogon
    /// for UAC prompts and the lock screen). Does nothing unless <see cref="Follow"/> is set, which only the
    /// SYSTEM desktop agent does; a normal user process isn't allowed to open the Winlogon desktop anyway.
    /// </summary>
    public static class InputDesktop
    {
        private const uint GENERIC_ALL = 0x10000000;
        private const int UOI_NAME = 2;

        public static volatile bool Follow;

        [ThreadStatic] private static IntPtr _current;
        [ThreadStatic] private static string _currentName;

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetThreadDesktop(IntPtr hDesktop);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool CloseDesktop(IntPtr hDesktop);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool GetUserObjectInformation(IntPtr hObj, int nIndex, StringBuilder pvInfo, uint nLength, out uint lpnLengthNeeded);

        /// <summary>Name of the desktop this thread is attached to ("Default", "Winlogon", ...), or null.</summary>
        public static string CurrentName { get { return _currentName; } }

        /// <summary>
        /// Attaches this thread to the input desktop if it changed. Returns true when the thread switched
        /// desktops, so capture objects tied to the old desktop must be rebuilt.
        /// </summary>
        public static bool Sync()
        {
            if (!Follow) return false;
            IntPtr h = OpenInputDesktop(0, false, GENERIC_ALL);
            if (h == IntPtr.Zero) return false;
            string name = GetName(h);
            if (_current != IntPtr.Zero && string.Equals(name, _currentName, StringComparison.OrdinalIgnoreCase))
            {
                CloseDesktop(h);
                return false;
            }
            // Fails if this thread owns windows or hooks; capture/input threads own neither. Retried next call.
            if (!SetThreadDesktop(h))
            {
                CloseDesktop(h);
                return false;
            }
            IntPtr old = _current;
            _current = h;
            _currentName = name;
            if (old != IntPtr.Zero) CloseDesktop(old);
            return true;
        }

        private static string GetName(IntPtr desktop)
        {
            var sb = new StringBuilder(256);
            uint needed;
            return GetUserObjectInformation(desktop, UOI_NAME, sb, (uint)(sb.Capacity * 2), out needed) ? sb.ToString() : "";
        }
    }

    /// <summary>Length-prefixed JSON messages between the OneLink window and the desktop agent.</summary>
    public static class AgentProtocol
    {
        /// <summary>Bump when messages change incompatibly.</summary>
        public const int Version = 1;
        public const int MaxMessageBytes = 4 * 1024 * 1024;

        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = MaxMessageBytes };

        public static string PipeName(int sessionId)
        {
            return "OneLinkHostAgent-" + sessionId;
        }

        /// <summary>The console agent's pipe for OneLink windows in disconnected (closed Remote Desktop) sessions.</summary>
        public const string ConsolePipeName = "OneLinkHostAgent-console";

        public static Dictionary<string, object> Msg(string type)
        {
            var m = new Dictionary<string, object>();
            m["t"] = type;
            return m;
        }

        public static void Write(Stream s, object writeLock, Dictionary<string, object> msg)
        {
            byte[] body = Encoding.UTF8.GetBytes(Json.Serialize(msg));
            if (body.Length > MaxMessageBytes) throw new InvalidDataException("Message too large.");
            byte[] frame = new byte[4 + body.Length];
            frame[0] = (byte)body.Length;
            frame[1] = (byte)(body.Length >> 8);
            frame[2] = (byte)(body.Length >> 16);
            frame[3] = (byte)(body.Length >> 24);
            Buffer.BlockCopy(body, 0, frame, 4, body.Length);
            lock (writeLock)
            {
                s.Write(frame, 0, frame.Length);
                s.Flush();
            }
        }

        /// <summary>Blocking read of one message. Returns null when the other side closed the pipe.</summary>
        public static Dictionary<string, object> Read(Stream s)
        {
            byte[] hdr = new byte[4];
            if (!ReadExact(s, hdr, 4)) return null;
            int len = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16) | (hdr[3] << 24);
            if (len <= 0 || len > MaxMessageBytes) throw new InvalidDataException("Bad message length.");
            byte[] body = new byte[len];
            if (!ReadExact(s, body, len)) return null;
            var msg = Json.DeserializeObject(Encoding.UTF8.GetString(body)) as Dictionary<string, object>;
            if (msg == null || !(msg.ContainsKey("t") && msg["t"] is string)) throw new InvalidDataException("Bad message.");
            return msg;
        }

        private static bool ReadExact(Stream s, byte[] buf, int count)
        {
            int got = 0;
            while (got < count)
            {
                int n = s.Read(buf, got, count - got);
                if (n <= 0) return false;
                got += n;
            }
            return true;
        }

        public static string Str(Dictionary<string, object> m, string key)
        {
            object v;
            return m.TryGetValue(key, out v) && v != null ? v.ToString() : null;
        }

        public static long Long(Dictionary<string, object> m, string key)
        {
            object v;
            if (!m.TryGetValue(key, out v) || v == null) return 0;
            try { return Convert.ToInt64(v); } catch { return 0; }
        }

        public static bool Bool(Dictionary<string, object> m, string key)
        {
            object v;
            return m.TryGetValue(key, out v) && v is bool && (bool)v;
        }

        public static Dictionary<string, object> FromProgress(FileTransferProgress p)
        {
            var m = Msg("progress");
            m["id"] = (long)p.Id;
            m["incoming"] = p.Incoming;
            m["name"] = p.FileName;
            m["total"] = p.TotalBytes;
            m["done"] = p.TransferredBytes;
            m["completed"] = p.Completed;
            m["failed"] = p.Failed;
            m["error"] = p.Error;
            m["saved"] = p.SavedPath;
            return m;
        }

        public static FileTransferProgress ToProgress(Dictionary<string, object> m)
        {
            return new FileTransferProgress
            {
                Id = (uint)Long(m, "id"),
                Incoming = Bool(m, "incoming"),
                FileName = Str(m, "name"),
                TotalBytes = Long(m, "total"),
                TransferredBytes = Long(m, "done"),
                Completed = Bool(m, "completed"),
                Failed = Bool(m, "failed"),
                Error = Str(m, "error"),
                SavedPath = Str(m, "saved")
            };
        }
    }

    /// <summary>The signed-in user of a session, for the pipe ACL and for impersonated file access.</summary>
    internal sealed class SessionUser : IDisposable
    {
        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr token);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        private readonly WindowsIdentity _identity;

        private SessionUser(WindowsIdentity identity)
        {
            _identity = identity;
        }

        /// <summary>Requires SYSTEM (SeTcbPrivilege). Returns null if nobody is signed in to the session.</summary>
        public static SessionUser ForSession(int sessionId)
        {
            IntPtr token;
            if (!WTSQueryUserToken((uint)sessionId, out token)) return null;
            try { return new SessionUser(new WindowsIdentity(token)); }
            finally { CloseHandle(token); }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, uint processId);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

        /// <summary>The user a process runs as (SYSTEM only). Null if the process or its token can't be opened.</summary>
        public static SessionUser FromProcess(uint processId)
        {
            const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
            const uint TOKEN_QUERY = 0x0008, TOKEN_DUPLICATE = 0x0002, TOKEN_IMPERSONATE = 0x0004;
            IntPtr proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, processId);
            if (proc == IntPtr.Zero) return null;
            try
            {
                IntPtr token;
                if (!OpenProcessToken(proc, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE, out token)) return null;
                try { return new SessionUser(new WindowsIdentity(token)); }
                finally { CloseHandle(token); }
            }
            finally { CloseHandle(proc); }
        }

        public SecurityIdentifier Sid { get { return _identity.User; } }

        /// <summary>The user's token, owned by this object (valid until Dispose).</summary>
        public IntPtr Token { get { return _identity.Token; } }

        public IDisposable Impersonate()
        {
            return _identity.Impersonate();
        }

        public void Dispose()
        {
            _identity.Dispose();
        }
    }

    /// <summary>Windows session states (Remote Desktop sessions that were closed stay "disconnected").</summary>
    internal static class WindowsSessions
    {
        private const int WTSConnectState = 8;
        private const int WTSDisconnected = 4;

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSQuerySessionInformation(IntPtr server, uint sessionId, int infoClass, out IntPtr buffer, out uint bytes);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSEnumerateSessions(IntPtr server, uint reserved, uint version, out IntPtr sessions, out uint count);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr memory);

        [StructLayout(LayoutKind.Sequential)]
        private struct WTS_SESSION_INFO
        {
            public uint SessionId;
            public IntPtr WinStationName;
            public int State;
        }

        public static bool IsDisconnected(uint sessionId)
        {
            IntPtr buf; uint bytes;
            if (!WTSQuerySessionInformation(IntPtr.Zero, sessionId, WTSConnectState, out buf, out bytes)) return false;
            try { return bytes >= 4 && Marshal.ReadInt32(buf) == WTSDisconnected; }
            finally { WTSFreeMemory(buf); }
        }

        /// <summary>True when some session other than <paramref name="except"/> is disconnected (a closed Remote Desktop session).</summary>
        public static bool AnyDisconnected(uint except)
        {
            IntPtr list; uint count;
            if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out list, out count)) return false;
            try
            {
                int size = Marshal.SizeOf(typeof(WTS_SESSION_INFO));
                for (int i = 0; i < count; i++)
                {
                    var info = (WTS_SESSION_INFO)Marshal.PtrToStructure(new IntPtr(list.ToInt64() + i * size), typeof(WTS_SESSION_INFO));
                    if (info.SessionId != 0 && info.SessionId != except && info.State == WTSDisconnected) return true;
                }
                return false;
            }
            finally { WTSFreeMemory(list); }
        }
    }

    /// <summary>"OneLinkRDP.exe --desktop-agent": runs as SYSTEM in the user's session, started by the service.</summary>
    public static class DesktopAgent
    {
        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeClientProcessId(IntPtr pipe, out uint clientProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ProcessIdToSessionId(uint processId, out uint sessionId);

        public static int Run(string[] args)
        {
            using (var me = WindowsIdentity.GetCurrent())
            {
                if (!me.IsSystem) return 2; // only the service may start us
            }

            int parentPid = 0;
            string sasEventName = null;
            for (int i = 0; i + 1 < args.Length; i++)
            {
                if (args[i] == "--parent") int.TryParse(args[i + 1], out parentPid);
                else if (args[i] == "--sas-event") sasEventName = args[i + 1];
            }

            // Exit together with the service, so a stopped or uninstalled helper leaves nothing running.
            if (parentPid > 0)
            {
                try
                {
                    Process parent = Process.GetProcessById(parentPid);
                    var watch = new Thread(() => { try { parent.WaitForExit(); } catch { } Environment.Exit(0); });
                    watch.IsBackground = true;
                    watch.Start();
                }
                catch (ArgumentException) { return 3; }
            }

            try { SetProcessDPIAware(); } catch { } // same coordinates as the WPF window (system DPI aware)
            InputDesktop.Follow = true;

            int session = Process.GetCurrentProcess().SessionId;

            EventWaitHandle sasEvent = null;
            if (!string.IsNullOrEmpty(sasEventName))
            {
                try { sasEvent = EventWaitHandle.OpenExisting(sasEventName); } catch { sasEvent = null; }
            }
            var sas = new SecureAttentionSignal(sasEvent);

            // Unattended access: host from now on, also at the sign-in screen before anyone signs in.
            UnattendedHost unattended = null;
            UnattendedConfig config = UnattendedConfig.TryLoad();
            if (config != null)
            {
                unattended = new UnattendedHost(config, sas.Signal);
                unattended.Start();
            }

            SessionUser user = SessionUser.ForSession(session);
            // Sign-in screen: a OneLink window left in a closed Remote Desktop session can't capture anything
            // itself, so it may host this screen (the sign-in screen) through us until someone signs in here.
            if (user == null) ServeDetachedWindowsUntilSignIn(session, sas, unattended);
            while (user == null)
            {
                Thread.Sleep(2000);
                user = SessionUser.ForSession(session);
            }

            using (user)
            {
                if (unattended != null) unattended.SetUser(user);

                string pipeName = AgentProtocol.PipeName(session);
                while (true)
                {
                    NamedPipeServerStream pipe;
                    try
                    {
                        pipe = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                            PipeOptions.Asynchronous, 65536, 65536, BuildPipeSecurity(user.Sid));
                    }
                    catch (IOException)
                    {
                        return 5; // another agent (or a squatter) owns the name
                    }

                    using (pipe)
                    {
                        try { pipe.WaitForConnection(); }
                        catch (IOException) { continue; }

                        if (!ClientIsInSession(pipe, session))
                        {
                            try { pipe.Disconnect(); } catch { }
                            continue;
                        }

                        try { new AgentConnection(pipe, user, sas, unattended).Run(); }
                        catch { }
                    }
                }
            }
        }

        /// <summary>
        /// While nobody is signed in to this (console) session, accepts OneLink windows from disconnected sessions
        /// on AgentProtocol.ConsolePipeName. Only a process in a disconnected session gets through; it then hosts
        /// this session's screen, which shows the Windows sign-in screen, so a viewer still needs a Windows account.
        /// </summary>
        private static void ServeDetachedWindowsUntilSignIn(int session, SecureAttentionSignal sas, UnattendedHost unattended)
        {
            while (true)
            {
                using (SessionUser signedIn = SessionUser.ForSession(session))
                    if (signedIn != null) return;

                NamedPipeServerStream pipe;
                try
                {
                    var ps = new PipeSecurity();
                    ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                        PipeAccessRights.FullControl, AccessControlType.Allow));
                    ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                        PipeAccessRights.ReadWrite, AccessControlType.Allow));
                    ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                        PipeAccessRights.FullControl, AccessControlType.Deny));
                    pipe = new NamedPipeServerStream(AgentProtocol.ConsolePipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous, 65536, 65536, ps);
                }
                catch (IOException)
                {
                    Thread.Sleep(5000); // another agent (or a squatter) owns the name
                    continue;
                }

                using (pipe)
                {
                    IAsyncResult wait = pipe.BeginWaitForConnection(null, null);
                    bool connected = false;
                    while (!connected)
                    {
                        if (wait.AsyncWaitHandle.WaitOne(2000)) { connected = true; break; }
                        using (SessionUser signedIn = SessionUser.ForSession(session))
                            if (signedIn != null) return;
                    }
                    try { pipe.EndWaitForConnection(wait); }
                    catch (IOException) { continue; }

                    uint pid, clientSession;
                    if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out pid) ||
                        !ProcessIdToSessionId(pid, out clientSession) ||
                        clientSession == (uint)session || !WindowsSessions.IsDisconnected(clientSession))
                    {
                        try { pipe.Disconnect(); } catch { }
                        continue;
                    }

                    using (SessionUser client = SessionUser.FromProcess(pid))
                    {
                        if (client == null) { try { pipe.Disconnect(); } catch { } continue; }
                        // This connection may only ever show the sign-in screen. The moment anyone signs in to this
                        // session (possibly another user, in the same session number), end this agent process at
                        // once, which stops the stream; the service starts a fresh agent for the new user.
                        var watch = new Thread(() =>
                        {
                            while (true)
                            {
                                Thread.Sleep(200);
                                using (SessionUser signedIn = SessionUser.ForSession(session))
                                    if (signedIn != null) Environment.Exit(6);
                            }
                        }) { IsBackground = true, Name = "OneLink sign-in watch" };
                        watch.Start();
                        try { new AgentConnection(pipe, client, sas, unattended).Run(); }
                        catch { }
                    }
                }
            }
        }

        private static PipeSecurity BuildPipeSecurity(SecurityIdentifier user)
        {
            var ps = new PipeSecurity();
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(user, PipeAccessRights.ReadWrite, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl, AccessControlType.Deny));
            return ps;
        }

        private static bool ClientIsInSession(NamedPipeServerStream pipe, int session)
        {
            uint pid, sid;
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out pid)) return false;
            if (!ProcessIdToSessionId(pid, out sid)) return false;
            return sid == (uint)session;
        }
    }

    /// <summary>Generates Ctrl+Alt+Del through the service's SYSTEM-only event, ignoring double-clicks.</summary>
    internal sealed class SecureAttentionSignal
    {
        private readonly EventWaitHandle _event;
        private readonly object _gate = new object();
        private DateTime _last = DateTime.MinValue;

        public SecureAttentionSignal(EventWaitHandle sasEvent)
        {
            _event = sasEvent;
        }

        public bool Signal()
        {
            if (_event == null) return false;
            lock (_gate)
            {
                if ((DateTime.UtcNow - _last).TotalSeconds < 2) return true;
                _last = DateTime.UtcNow;
            }
            try { return _event.Set(); } catch { return false; }
        }
    }

    /// <summary>One OneLink window connected to the agent. PIN hosting lives exactly as long as this connection.</summary>
    internal sealed class AgentConnection
    {
        private static readonly TimeSpan ConsentTimeout = TimeSpan.FromMinutes(2);

        private readonly Stream _pipe;
        private readonly SessionUser _user;
        private readonly SecureAttentionSignal _sas;
        private readonly UnattendedHost _unattended;
        private readonly object _writeLock = new object();
        private readonly object _engineLock = new object();
        private readonly Dictionary<long, TaskCompletionSource<bool>> _consents = new Dictionary<long, TaskCompletionSource<bool>>();
        private long _nextConsentId;
        private ScreenHostEngine _engine;
        // True while _engine is the shared unattended host (which outlives this connection) rather than our own.
        private bool _engineShared;
        private Action _unwire;
        private volatile bool _closed;

        public AgentConnection(Stream pipe, SessionUser user, SecureAttentionSignal sas, UnattendedHost unattended)
        {
            _pipe = pipe;
            _user = user;
            _sas = sas;
            _unattended = unattended;
        }

        /// <summary>True when the pipe was created by SYSTEM or an elevated administrator (owner SID), i.e. by the
        /// helper's agent and not by a program the signed-in user started. Reading the owner needs only READ_CONTROL,
        /// which a read/write client handle has, so this also works for standard users.</summary>
        internal static bool ServerIsInstalledHelper(NamedPipeClientStream pipe)
        {
            try
            {
                var owner = pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                return owner != null && (owner.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                                         owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));
            }
            catch { return false; }
        }

        private void Send(Dictionary<string, object> msg)
        {
            if (_closed) return;
            try { AgentProtocol.Write(_pipe, _writeLock, msg); }
            catch { _closed = true; }
        }

        public void Run()
        {
            try
            {
                var hello = AgentProtocol.Read(_pipe);
                if (hello == null || AgentProtocol.Str(hello, "t") != "hello") return;
                var reply = AgentProtocol.Msg("hello");
                reply["proto"] = AgentProtocol.Version;
                reply["version"] = AppVersion.Current;
                reply["unattended"] = _unattended != null;
                Send(reply);
                if (AgentProtocol.Long(hello, "proto") != AgentProtocol.Version) return;

                while (!_closed)
                {
                    var m = AgentProtocol.Read(_pipe);
                    if (m == null) break;
                    Handle(m);
                }
            }
            finally
            {
                _closed = true;
                StopEngine();
                lock (_consents)
                {
                    foreach (var tcs in _consents.Values) tcs.TrySetResult(false);
                    _consents.Clear();
                }
            }
        }

        private void Handle(Dictionary<string, object> m)
        {
            switch (AgentProtocol.Str(m, "t"))
            {
                case "start": Start(m); break;
                case "stop": StopEngine(); break;
                case "disconnectViewer":
                {
                    var e = _engine;
                    if (e != null) { var unused = e.DisconnectViewerAsync(); }
                    break;
                }
                case "consent":
                {
                    TaskCompletionSource<bool> tcs;
                    long id = AgentProtocol.Long(m, "id");
                    lock (_consents)
                    {
                        if (_consents.TryGetValue(id, out tcs)) _consents.Remove(id);
                    }
                    if (tcs != null) tcs.TrySetResult(AgentProtocol.Bool(m, "approved"));
                    break;
                }
                case "clipboard":
                {
                    var e = _engine;
                    string text = AgentProtocol.Str(m, "text");
                    if (e != null && text != null) e.SendClipboardText(text);
                    break;
                }
                case "sendFile":
                    SendFile(AgentProtocol.Long(m, "id"), AgentProtocol.Str(m, "path"));
                    break;
                case "chat":
                {
                    var e = _engine;
                    string text = AgentProtocol.Str(m, "text");
                    if (e != null && text != null) e.SendChat(text);
                    break;
                }
                case "notice":
                {
                    var e = _engine;
                    string text = AgentProtocol.Str(m, "text");
                    if (e != null && text != null) e.SendNotice(text);
                    break;
                }
                case "permissions":
                {
                    var e = _engine;
                    if (e != null) e.SetTransferPermissions(AgentProtocol.Bool(m, "clipboard"), AgentProtocol.Bool(m, "files"));
                    break;
                }
                case "pauseInput":
                {
                    var e = _engine;
                    if (e != null) e.SetInputPaused(AgentProtocol.Bool(m, "paused"));
                    break;
                }
            }
        }

        private void Start(Dictionary<string, object> m)
        {
            StopEngine();

            string partnerId = AgentProtocol.Str(m, "partnerId");
            string pin = AgentProtocol.Str(m, "pin");

            // Unattended access already holds this Partner ID's relay room (one host per room): add the PIN to it.
            if (_unattended != null && _unattended.Serves(partnerId))
            {
                ScreenHostEngine shared = _unattended.Engine;
                try { shared.SetSessionPin(pin, AskConsentAsync); }
                catch (Exception ex)
                {
                    var fail = AgentProtocol.Msg("startFailed");
                    fail["error"] = ex.Message;
                    Send(fail);
                    return;
                }
                lock (_engineLock)
                {
                    _engine = shared;
                    _engineShared = true;
                    _unwire = Wire(shared);
                }
                var ok = AgentProtocol.Msg("started");
                ok["relayUrl"] = shared.ActiveRelayUrl;
                ok["receiveFolder"] = shared.ReceiveFolder;
                ok["unattended"] = true;
                Send(ok);
                if (shared.IsViewerConnected)
                {
                    var v = AgentProtocol.Msg("viewerConnected");
                    v["name"] = "Remote Viewer";
                    v["unattended"] = shared.IsViewerUnattended;
                    Send(v);
                }
                return;
            }

            string receiveFolder = AgentProtocol.Str(m, "receiveFolder");
            if (string.IsNullOrEmpty(receiveFolder) || !Path.IsPathRooted(receiveFolder) || receiveFolder.StartsWith(@"\\"))
                receiveFolder = null; // only a local absolute path; written as the user anyway

            ScreenHostEngine engine;
            try
            {
                engine = new ScreenHostEngine(
                    AgentProtocol.Str(m, "relayUrl"),
                    partnerId,
                    pin,
                    AgentProtocol.Str(m, "relaySecret"),
                    AskConsentAsync,
                    receiveFolder ?? Path.Combine(Path.GetTempPath(), "OneLink Received"),
                    _user.Impersonate);
            }
            catch (Exception ex)
            {
                var fail = AgentProtocol.Msg("startFailed");
                fail["error"] = ex.Message;
                Send(fail);
                return;
            }

            engine.SecureAttentionHandler = _sas.Signal;
            lock (_engineLock)
            {
                _engine = engine;
                _engineShared = false;
                _unwire = Wire(engine);
            }

            Task.Run(async () =>
            {
                try
                {
                    await engine.StartAsync().ConfigureAwait(false);
                    var ok = AgentProtocol.Msg("started");
                    ok["relayUrl"] = engine.ActiveRelayUrl;
                    ok["receiveFolder"] = engine.ReceiveFolder;
                    Send(ok);
                }
                catch (Exception ex)
                {
                    lock (_engineLock)
                    {
                        if (_engine == engine) { _engine = null; if (_unwire != null) { _unwire(); _unwire = null; } }
                    }
                    try { engine.Dispose(); } catch { }
                    var fail = AgentProtocol.Msg("startFailed");
                    fail["error"] = ex.Message;
                    Send(fail);
                }
            });
        }

        /// <summary>Forwards an engine's events to the window. Returns the action that stops forwarding.</summary>
        private Action Wire(ScreenHostEngine engine)
        {
            Action<string> status = text =>
            {
                var s = AgentProtocol.Msg("status");
                s["text"] = text;
                s["running"] = engine.IsRunning;
                Send(s);
            };
            Action<string> connected = name =>
            {
                var s = AgentProtocol.Msg("viewerConnected");
                s["name"] = name;
                s["unattended"] = engine.IsViewerUnattended;
                Send(s);
            };
            Action disconnected = () => Send(AgentProtocol.Msg("viewerDisconnected"));
            Action<string> clipboard = text =>
            {
                var s = AgentProtocol.Msg("clipboard");
                s["text"] = text;
                Send(s);
            };
            Action<FileTransferProgress> progress = p => Send(AgentProtocol.FromProgress(p));
            Action<string> chat = text =>
            {
                var s = AgentProtocol.Msg("chat");
                s["text"] = text;
                Send(s);
            };
            Action<bool> privacy = on =>
            {
                var s = AgentProtocol.Msg("privacy");
                s["on"] = on;
                Send(s);
            };

            engine.StatusChanged += status;
            engine.ViewerConnected += connected;
            engine.ViewerDisconnected += disconnected;
            engine.ClipboardTextReceived += clipboard;
            engine.TransferProgress += progress;
            engine.ChatReceived += chat;
            engine.PrivacyModeRequested += privacy;
            Action<bool> recording = on =>
            {
                var s = AgentProtocol.Msg("recording");
                s["on"] = on;
                Send(s);
            };
            engine.ViewerRecordingChanged += recording;
            Action<AnnotationEvent> annotation = a =>
            {
                var s = AgentProtocol.Msg("annotation");
                s["wire"] = a.ToWire();
                Send(s);
            };
            engine.AnnotationReceived += annotation;
            return () =>
            {
                engine.StatusChanged -= status;
                engine.ViewerConnected -= connected;
                engine.ViewerDisconnected -= disconnected;
                engine.ClipboardTextReceived -= clipboard;
                engine.TransferProgress -= progress;
                engine.ChatReceived -= chat;
                engine.PrivacyModeRequested -= privacy;
                engine.ViewerRecordingChanged -= recording;
                engine.AnnotationReceived -= annotation;
            };
        }

        private void StopEngine()
        {
            ScreenHostEngine e;
            bool shared;
            lock (_engineLock)
            {
                e = _engine;
                shared = _engineShared;
                _engine = null;
                _engineShared = false;
                if (_unwire != null) { _unwire(); _unwire = null; }
            }
            if (e == null) return;
            if (shared)
            {
                e.ClearSessionPin(); // unattended access keeps running; only the PIN goes
                e.SetInputPaused(false); // a pause belonged to the window's session bar
                e.SetTransferPermissions(true, true);
            }
            else { try { e.Dispose(); } catch { } }
        }

        private async Task<bool> AskConsentAsync(string viewerName)
        {
            if (_closed) return false;
            var tcs = new TaskCompletionSource<bool>();
            long id = Interlocked.Increment(ref _nextConsentId);
            lock (_consents) _consents[id] = tcs;
            var m = AgentProtocol.Msg("consentRequest");
            m["id"] = id;
            m["name"] = viewerName;
            Send(m);

            Task done = await Task.WhenAny(tcs.Task, Task.Delay(ConsentTimeout)).ConfigureAwait(false);
            lock (_consents) _consents.Remove(id);
            return done == tcs.Task && tcs.Task.Result;
        }

        private void SendFile(long requestId, string path)
        {
            var e = _engine;
            Task.Run(async () =>
            {
                string error = null;
                try
                {
                    if (e == null) throw new InvalidOperationException("No viewer is connected.");
                    if (string.IsNullOrEmpty(path) || !Path.IsPathRooted(path)) throw new ArgumentException("Invalid file path.");
                    await e.SendFileAsync(path).ConfigureAwait(false); // opened while impersonating the user
                }
                catch (Exception ex) { error = ex.Message; }
                var r = AgentProtocol.Msg("sendFileDone");
                r["id"] = requestId;
                r["error"] = error;
                Send(r);
            });
        }
    }

    /// <summary>
    /// OneLink-window side: an IRemoteHost that asks the desktop agent to host. Used automatically when the
    /// helper service is installed, running and the same version as this window.
    /// </summary>
    public sealed class AgentHostClient : IRemoteHost
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool WaitNamedPipe(string name, uint timeout);

        private readonly NamedPipeClientStream _pipe;
        private readonly object _writeLock = new object();
        private readonly Func<string, Task<bool>> _consentCallback;
        private readonly Dictionary<long, TaskCompletionSource<string>> _sendFiles = new Dictionary<long, TaskCompletionSource<string>>();
        private readonly string _relayUrl, _partnerId, _pin, _relaySecret;
        private TaskCompletionSource<string> _startTcs;
        private long _nextSendId;
        private string _activeRelayUrl;
        private string _receiveFolder;
        private volatile bool _running;
        private volatile bool _viewerConnected;
        private volatile bool _disposed;

        public event Action<string> StatusChanged;
        public event Action<string> ViewerConnected;
        public event Action ViewerDisconnected;
        public event Action<string> ClipboardTextReceived;
        public event Action<FileTransferProgress> TransferProgress;
        public event Action<string> ChatReceived;
        public event Action<bool> PrivacyModeRequested;
        public event Action<bool> ViewerRecordingChanged;
        public event Action<AnnotationEvent> AnnotationReceived;

        public bool IsRunning { get { return _running && !_disposed; } }
        public bool IsViewerConnected { get { return _viewerConnected; } }
        public bool IsViewerUnattended { get { return _viewerConnected && _viewerUnattended; } }
        private volatile bool _viewerUnattended;
        public string ActiveRelayUrl { get { return _activeRelayUrl ?? _relayUrl; } }
        public string ReceiveFolder { get { return _receiveFolder ?? FileTransferManager.DefaultReceiveFolder(); } }

        private AgentHostClient(NamedPipeClientStream pipe, string relayUrl, string partnerId, string pin, string relaySecret,
            Func<string, Task<bool>> consentCallback)
        {
            _pipe = pipe;
            _relayUrl = relayUrl;
            _partnerId = partnerId;
            _pin = pin;
            _relaySecret = relaySecret;
            _consentCallback = consentCallback;
        }

        /// <summary>
        /// Connects to this session's desktop agent. Returns null (with a reason for the user, or null if the
        /// helper simply isn't installed) when hosting should stay in-process. Blocks for up to ~2 s.
        /// </summary>
        /// <param name="expectAgent">The helper service is running: wait a little for the agent's pipe (it is
        /// re-created after each disconnect, and the agent starts a few seconds after sign-in).</param>
        public static AgentHostClient TryConnect(string relayUrl, string partnerId, string pin, string relaySecret,
            Func<string, Task<bool>> consentCallback, bool expectAgent, out string unavailableReason)
        {
            unavailableReason = null;
            if (Environment.OSVersion.Platform != PlatformID.Win32NT) return null;

            string name = AgentProtocol.PipeName(Process.GetCurrentProcess().SessionId);
            // In a closed Remote Desktop session Windows draws nothing here; host the PC's own screen
            // (its sign-in screen) through the console agent instead.
            if (ScreenHostEngine.IsInDetachedSession() && WindowsSessions.IsDisconnected((uint)Process.GetCurrentProcess().SessionId))
                name = AgentProtocol.ConsolePipeName;
            var waited = Stopwatch.StartNew();
            while (!WaitNamedPipe(@"\\.\pipe\" + name, 1) && Marshal.GetLastWin32Error() == 2) // ERROR_FILE_NOT_FOUND
            {
                if (!expectAgent) return null;
                if (waited.ElapsedMilliseconds > 3000)
                {
                    unavailableReason = "the helper is installed but not answering yet.";
                    return null;
                }
                Thread.Sleep(100);
            }

            var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
            try
            {
                pipe.Connect(1500);
                // The PIN and relay secret go over this pipe: only talk to the helper's own agent, which runs as SYSTEM
                // (a program the user started could have created a pipe with this name while the agent was down).
                if (!AgentConnection.ServerIsInstalledHelper(pipe))
                {
                    pipe.Dispose();
                    unavailableReason = "another program answered instead of the helper.";
                    return null;
                }
                var hello = AgentProtocol.Msg("hello");
                hello["proto"] = AgentProtocol.Version;
                hello["version"] = AppVersion.Current;
                AgentProtocol.Write(pipe, new object(), hello);

                var readTask = Task.Run(() => AgentProtocol.Read(pipe));
                if (!readTask.Wait(2000) || readTask.Result == null)
                    throw new IOException("The helper did not answer.");
                var reply = readTask.Result;
                string agentVersion = AgentProtocol.Str(reply, "version");
                if (AgentProtocol.Long(reply, "proto") != AgentProtocol.Version || agentVersion != AppVersion.Current)
                {
                    unavailableReason = "the helper is version " + (agentVersion ?? "?") +
                        ". Turn it off and on again to update it to " + AppVersion.Current + ".";
                    pipe.Dispose();
                    return null;
                }
            }
            catch (TimeoutException)
            {
                pipe.Dispose();
                unavailableReason = "the helper is busy (is OneLink open twice?).";
                return null;
            }
            catch (Exception ex)
            {
                pipe.Dispose();
                unavailableReason = "could not reach the helper (" + ex.Message + ").";
                return null;
            }

            var client = new AgentHostClient(pipe, relayUrl, partnerId, pin, relaySecret, consentCallback);
            var reader = new Thread(client.ReadLoop) { IsBackground = true, Name = "OneLink helper pipe" };
            reader.Start();
            return client;
        }

        private void Send(Dictionary<string, object> msg)
        {
            AgentProtocol.Write(_pipe, _writeLock, msg);
        }

        public async Task StartAsync()
        {
            var tcs = new TaskCompletionSource<string>();
            _startTcs = tcs;
            var m = AgentProtocol.Msg("start");
            m["relayUrl"] = _relayUrl;
            m["partnerId"] = _partnerId;
            m["pin"] = _pin;
            m["relaySecret"] = _relaySecret;
            m["receiveFolder"] = FileTransferManager.DefaultReceiveFolder();
            Send(m);

            Task done = await Task.WhenAny(tcs.Task, Task.Delay(60000)).ConfigureAwait(false);
            if (done != tcs.Task) throw new IOException("The helper did not connect to the relay in time.");
            string error = tcs.Task.Result;
            if (error != null) throw new IOException(error);
        }

        public Task DisconnectViewerAsync()
        {
            try { Send(AgentProtocol.Msg("disconnectViewer")); } catch { }
            return Task.FromResult(true);
        }

        public void SendClipboardText(string text)
        {
            if (!_viewerConnected || string.IsNullOrEmpty(text)) return;
            var m = AgentProtocol.Msg("clipboard");
            m["text"] = text;
            try { Send(m); } catch { }
        }

        public void SendNotice(string text)
        {
            if (string.IsNullOrEmpty(text)) return;
            var m = AgentProtocol.Msg("notice");
            m["text"] = text;
            try { Send(m); } catch { }
        }

        public void SetTransferPermissions(bool clipboard, bool files)
        {
            var m = AgentProtocol.Msg("permissions");
            m["clipboard"] = clipboard;
            m["files"] = files;
            try { Send(m); } catch { }
        }

        public void SetInputPaused(bool paused)
        {
            var m = AgentProtocol.Msg("pauseInput");
            m["paused"] = paused;
            try { Send(m); } catch { }
        }

        public void SendChat(string text)
        {
            if (!_viewerConnected || string.IsNullOrEmpty(text)) return;
            var m = AgentProtocol.Msg("chat");
            m["text"] = text;
            try { Send(m); } catch { }
        }

        public async Task SendFileAsync(string path)
        {
            if (!_viewerConnected) throw new InvalidOperationException("No viewer is connected.");
            var tcs = new TaskCompletionSource<string>();
            long id = Interlocked.Increment(ref _nextSendId);
            lock (_sendFiles) _sendFiles[id] = tcs;
            var m = AgentProtocol.Msg("sendFile");
            m["id"] = id;
            m["path"] = Path.GetFullPath(path);
            Send(m);
            string error = await tcs.Task.ConfigureAwait(false);
            if (error != null) throw new IOException(error);
        }

        private void ReadLoop()
        {
            try
            {
                while (!_disposed)
                {
                    var m = AgentProtocol.Read(_pipe);
                    if (m == null) break;
                    Handle(m);
                }
            }
            catch { }
            finally
            {
                bool wasRunning = _running;
                _running = false;
                var st = _startTcs;
                if (st != null) st.TrySetResult("The admin prompt & lock screen helper stopped.");
                lock (_sendFiles)
                {
                    foreach (var t in _sendFiles.Values) t.TrySetResult("The helper stopped.");
                    _sendFiles.Clear();
                }
                if (_viewerConnected)
                {
                    _viewerConnected = false;
                    var h = ViewerDisconnected; if (h != null) h();
                }
                if (wasRunning && !_disposed) RaiseStatus("Remote sharing stopped (helper disconnected).");
            }
        }

        private void Handle(Dictionary<string, object> m)
        {
            switch (AgentProtocol.Str(m, "t"))
            {
                case "started":
                    _activeRelayUrl = AgentProtocol.Str(m, "relayUrl");
                    _receiveFolder = AgentProtocol.Str(m, "receiveFolder");
                    _running = true;
                    { var st = _startTcs; if (st != null) st.TrySetResult(null); }
                    break;
                case "startFailed":
                    _running = false;
                    { var st = _startTcs; if (st != null) st.TrySetResult(AgentProtocol.Str(m, "error") ?? "Unknown error"); }
                    break;
                case "status":
                    _running = AgentProtocol.Bool(m, "running");
                    RaiseStatus(AgentProtocol.Str(m, "text"));
                    break;
                case "viewerConnected":
                    _viewerUnattended = AgentProtocol.Bool(m, "unattended");
                    _viewerConnected = true;
                    { var h = ViewerConnected; if (h != null) h(AgentProtocol.Str(m, "name") ?? "Remote Viewer"); }
                    break;
                case "viewerDisconnected":
                    _viewerConnected = false;
                    { var h = ViewerDisconnected; if (h != null) h(); }
                    break;
                case "consentRequest":
                    AnswerConsent(AgentProtocol.Long(m, "id"), AgentProtocol.Str(m, "name") ?? "Remote Viewer");
                    break;
                case "clipboard":
                {
                    string text = AgentProtocol.Str(m, "text");
                    var h = ClipboardTextReceived;
                    if (h != null && !string.IsNullOrEmpty(text)) h(text);
                    break;
                }
                case "annotation":
                {
                    var h = AnnotationReceived;
                    AnnotationEvent a = AnnotationEvent.FromWire(AgentProtocol.Str(m, "wire"));
                    if (h != null && a != null) h(a);
                    break;
                }
                case "recording":
                {
                    var h = ViewerRecordingChanged;
                    if (h != null) h(AgentProtocol.Bool(m, "on"));
                    break;
                }
                case "privacy":
                {
                    var h = PrivacyModeRequested;
                    if (h != null) h(AgentProtocol.Bool(m, "on"));
                    break;
                }
                case "chat":
                {
                    string text = AgentProtocol.Str(m, "text");
                    var h = ChatReceived;
                    if (h != null && !string.IsNullOrEmpty(text)) h(text);
                    break;
                }
                case "progress":
                {
                    var h = TransferProgress;
                    if (h != null) h(AgentProtocol.ToProgress(m));
                    break;
                }
                case "sendFileDone":
                {
                    TaskCompletionSource<string> tcs;
                    long id = AgentProtocol.Long(m, "id");
                    lock (_sendFiles)
                    {
                        if (_sendFiles.TryGetValue(id, out tcs)) _sendFiles.Remove(id);
                    }
                    if (tcs != null) tcs.TrySetResult(AgentProtocol.Str(m, "error"));
                    break;
                }
            }
        }

        private void AnswerConsent(long id, string viewerName)
        {
            Task.Run(async () =>
            {
                bool approved = true;
                if (_consentCallback != null)
                {
                    try { approved = await _consentCallback(viewerName).ConfigureAwait(false); }
                    catch { approved = false; }
                }
                var r = AgentProtocol.Msg("consent");
                r["id"] = id;
                r["approved"] = approved;
                try { Send(r); } catch { }
            });
        }

        private void RaiseStatus(string text)
        {
            var h = StatusChanged;
            if (h != null && text != null) h(text);
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            _running = false;
            try { Send(AgentProtocol.Msg("stop")); } catch { }
            try { _pipe.Dispose(); } catch { }
        }
    }
}
