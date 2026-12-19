using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace SecureRdpManager
{
    /// <summary>A command prompt on the host, driven by the viewer (packets 39-41, commands 0x26/0x27).</summary>
    public interface IRemoteShell : IDisposable
    {
        /// <summary>Text the shell printed (stdout and stderr), raised on a background thread.</summary>
        event Action<string> Output;
        /// <summary>The shell ended (exit code).</summary>
        event Action<int> Exited;
        void WriteLine(string line);
    }

    /// <summary>
    /// Shell over redirected pipes: cmd.exe in UTF-8 on Windows (/bin/sh elsewhere, for tests). Started either
    /// with Process (when this process already runs as the right user) or with CreateProcessAsUser and the
    /// signed-in user's token (from the SYSTEM desktop agent), so the viewer never gets a SYSTEM prompt.
    /// </summary>
    public sealed class PipeShell : IRemoteShell
    {
        public const int MaxLineChars = 4096;

        public event Action<string> Output;
        public event Action<int> Exited;

        private readonly StreamWriter _stdin;
        private readonly Process _process;       // Process-started shells
        private readonly IntPtr _processHandle;  // CreateProcessAsUser shells
        private int _exited;
        private int _disposed;
        private int _openReaders;

        private PipeShell(Process p)
        {
            _process = p;
            // StandardInput uses the console code page; the shell runs in UTF-8 (chcp 65001), so write UTF-8 ourselves.
            _stdin = new StreamWriter(p.StandardInput.BaseStream, new UTF8Encoding(false)) { AutoFlush = true };
            StartReader(p.StandardOutput.BaseStream);
            StartReader(p.StandardError.BaseStream);
        }

        private PipeShell(IntPtr processHandle, Stream stdin, Stream stdout)
        {
            _processHandle = processHandle;
            _stdin = new StreamWriter(stdin, new UTF8Encoding(false)) { AutoFlush = true };
            StartReader(stdout);
        }

        private static bool IsWindows { get { return Environment.OSVersion.Platform == PlatformID.Win32NT; } }

        /// <summary>Starts a shell as the user running this process.</summary>
        public static PipeShell StartAsCurrentUser()
        {
            // On Windows use our own pipes: Process.StandardInput can start with a UTF-8 BOM that cmd reads as part of
            // the first command.
            if (IsWindows) return StartAsUser(IntPtr.Zero, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
            var psi = IsWindows
                ? new ProcessStartInfo("cmd.exe", "/Q /K chcp 65001 >nul")
                : new ProcessStartInfo("/bin/sh", "-i");
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardInput = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.StandardOutputEncoding = Encoding.UTF8;
            psi.StandardErrorEncoding = Encoding.UTF8;
            psi.WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (string.IsNullOrEmpty(psi.WorkingDirectory) || !Directory.Exists(psi.WorkingDirectory)) psi.WorkingDirectory = Path.GetTempPath();
            Process p = Process.Start(psi);
            if (p == null) throw new InvalidOperationException("Could not start the command prompt.");
            return new PipeShell(p);
        }

        /// <summary>True when this process is SYSTEM, where a plain Process.Start would hand out a SYSTEM prompt.</summary>
        public static bool RunningAsSystem()
        {
            if (!IsWindows) return false;
            try
            {
                using (var id = WindowsIdentity.GetCurrent())
                    return id.User != null && id.User.IsWellKnown(WellKnownSidType.LocalSystemSid);
            }
            catch { return false; }
        }

        /// <summary>
        /// Starts cmd.exe as the user of <paramref name="userToken"/> (needs SYSTEM), in that user's profile folder.
        /// IntPtr.Zero starts it as this process's user.
        /// </summary>
        public static PipeShell StartAsUser(IntPtr userToken, string workingDirectory)
        {
            IntPtr primary = IntPtr.Zero, env = IntPtr.Zero;
            IntPtr inRead = IntPtr.Zero, inWrite = IntPtr.Zero, outRead = IntPtr.Zero, outWrite = IntPtr.Zero;
            try
            {
                if (userToken != IntPtr.Zero &&
                    !DuplicateTokenEx(userToken, MAXIMUM_ALLOWED, IntPtr.Zero, 2 /* SecurityImpersonation */, 1 /* TokenPrimary */, out primary))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                var sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), bInheritHandle = true };
                if (!CreatePipe(out inRead, out inWrite, ref sa, 0) || !CreatePipe(out outRead, out outWrite, ref sa, 0))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                // Our ends must not be inherited by the child
                SetHandleInformation(inWrite, HANDLE_FLAG_INHERIT, 0);
                SetHandleInformation(outRead, HANDLE_FLAG_INHERIT, 0);
                if (primary != IntPtr.Zero) CreateEnvironmentBlock(out env, primary, false);

                var si = new STARTUPINFO
                {
                    cb = Marshal.SizeOf(typeof(STARTUPINFO)),
                    dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW,
                    wShowWindow = 0,
                    hStdInput = inRead,
                    hStdOutput = outWrite,
                    hStdError = outWrite
                };
                PROCESS_INFORMATION pi;
                string cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");
                var cmdLine = new StringBuilder("\"" + cmd + "\" /Q /K chcp 65001 >nul");
                string dir = !string.IsNullOrEmpty(workingDirectory) && Directory.Exists(workingDirectory) ? workingDirectory : Environment.SystemDirectory;
                bool started = primary != IntPtr.Zero
                    ? CreateProcessAsUser(primary, null, cmdLine, IntPtr.Zero, IntPtr.Zero, true, CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, env, dir, ref si, out pi)
                    : CreateProcess(null, cmdLine, IntPtr.Zero, IntPtr.Zero, true, CREATE_NO_WINDOW, IntPtr.Zero, dir, ref si, out pi);
                if (!started) throw new Win32Exception(Marshal.GetLastWin32Error());
                CloseHandle(pi.hThread);
                CloseHandle(inRead); inRead = IntPtr.Zero;
                CloseHandle(outWrite); outWrite = IntPtr.Zero;
                var stdin = new FileStream(new SafeFileHandle(inWrite, true), FileAccess.Write, 4096);
                var stdout = new FileStream(new SafeFileHandle(outRead, true), FileAccess.Read, 4096);
                inWrite = IntPtr.Zero; outRead = IntPtr.Zero;
                return new PipeShell(pi.hProcess, stdin, stdout);
            }
            finally
            {
                if (env != IntPtr.Zero) DestroyEnvironmentBlock(env);
                if (primary != IntPtr.Zero) CloseHandle(primary);
                foreach (IntPtr h in new[] { inRead, inWrite, outRead, outWrite })
                    if (h != IntPtr.Zero) CloseHandle(h);
            }
        }

        private void StartReader(Stream s)
        {
            Interlocked.Increment(ref _openReaders);
            var t = new Thread(() =>
            {
                // cmd prints UTF-8 after chcp 65001, but some programs still print in the OEM code page: decode strictly
                // as UTF-8 and fall back to the OEM code page for chunks that aren't valid UTF-8.
                var utf8 = (Encoding)new UTF8Encoding(false, true);
                var decoder = utf8.GetDecoder();
                Encoding oem = null;
                try { oem = Encoding.GetEncoding(System.Globalization.CultureInfo.CurrentCulture.TextInfo.OEMCodePage); } catch { }
                byte[] buf = new byte[4096];
                char[] chars = new char[4097];
                try
                {
                    int n;
                    while ((n = s.Read(buf, 0, buf.Length)) > 0)
                    {
                        string text;
                        try
                        {
                            int c = decoder.GetChars(buf, 0, n, chars, 0);
                            text = new string(chars, 0, c);
                        }
                        catch (DecoderFallbackException)
                        {
                            decoder.Reset();
                            text = oem != null ? oem.GetString(buf, 0, n) : Encoding.UTF8.GetString(buf, 0, n);
                        }
                        var h = Output;
                        if (text.Length > 0 && h != null) { try { h(text); } catch { } }
                    }
                }
                catch { }
                if (Interlocked.Decrement(ref _openReaders) == 0) OnExited();
            }) { IsBackground = true, Name = "OneLink shell reader" };
            t.Start();
        }

        private void OnExited()
        {
            if (Interlocked.Exchange(ref _exited, 1) != 0) return;
            int code = -1;
            try
            {
                if (_process != null) { _process.WaitForExit(2000); code = _process.HasExited ? _process.ExitCode : -1; }
                else if (_processHandle != IntPtr.Zero) { WaitForSingleObject(_processHandle, 2000); uint ec; if (GetExitCodeProcess(_processHandle, out ec)) code = (int)ec; }
            }
            catch { }
            var h = Exited;
            if (h != null) { try { h(code); } catch { } }
        }

        public void WriteLine(string line)
        {
            if (_disposed != 0 || _exited != 0) return;
            if (line == null) line = "";
            if (line.Length > MaxLineChars) line = line.Substring(0, MaxLineChars);
            line = line.Replace("\r", "").Replace("\n", " ");
            try { _stdin.Write(line + (IsWindows ? "\r\n" : "\n")); } catch { }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try { _stdin.Dispose(); } catch { }
            try
            {
                if (_process != null)
                {
                    if (!_process.HasExited) KillTree(_process.Id);
                    _process.Dispose();
                }
                else if (_processHandle != IntPtr.Zero)
                {
                    uint pid = GetProcessId(_processHandle);
                    if (pid != 0) KillTree((int)pid);
                    CloseHandle(_processHandle);
                }
            }
            catch { }
        }

        private static void KillTree(int pid)
        {
            if (IsWindows)
            {
                try
                {
                    var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "taskkill.exe"), "/PID " + pid + " /T /F")
                    { UseShellExecute = false, CreateNoWindow = true };
                    using (var k = Process.Start(psi)) { if (k != null) k.WaitForExit(5000); }
                    return;
                }
                catch { }
            }
            try { using (var p = Process.GetProcessById(pid)) p.Kill(); } catch { }
        }

        // ---- interop ----
        private const uint MAXIMUM_ALLOWED = 0x02000000;
        private const uint HANDLE_FLAG_INHERIT = 1;
        private const int STARTF_USESTDHANDLES = 0x100, STARTF_USESHOWWINDOW = 0x1;
        private const uint CREATE_NO_WINDOW = 0x08000000, CREATE_UNICODE_ENVIRONMENT = 0x400;

        [StructLayout(LayoutKind.Sequential)]
        private struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public bool bInheritHandle; }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFO
        {
            public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attrs, int impersonationLevel, int tokenType, out IntPtr newToken);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CreatePipe(out IntPtr read, out IntPtr write, ref SECURITY_ATTRIBUTES sa, int size);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetHandleInformation(IntPtr h, uint mask, uint flags);
        [DllImport("userenv.dll", SetLastError = true)]
        private static extern bool CreateEnvironmentBlock(out IntPtr env, IntPtr token, bool inherit);
        [DllImport("userenv.dll", SetLastError = true)]
        private static extern bool DestroyEnvironmentBlock(IntPtr env);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CreateProcessAsUser(IntPtr token, string app, StringBuilder cmdLine, IntPtr pa, IntPtr ta, bool inherit,
            uint flags, IntPtr env, string dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CreateProcess(string app, StringBuilder cmdLine, IntPtr pa, IntPtr ta, bool inherit,
            uint flags, IntPtr env, string dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll")]
        private static extern uint WaitForSingleObject(IntPtr h, uint ms);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(IntPtr h, out uint code);
        [DllImport("kernel32.dll")]
        private static extern uint GetProcessId(IntPtr h);
    }
}
