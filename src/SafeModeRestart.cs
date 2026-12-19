using System;
using System.Diagnostics;
using System.IO;
using Microsoft.Win32;

namespace SecureRdpManager
{
    /// <summary>
    /// "Restart in Safe Mode with networking", for fixing a PC remotely (removing a driver or malware that loads in
    /// normal Windows). Runs as SYSTEM in the unattended host. Safe Mode is set for one boot only: the helper service
    /// clears it as soon as it starts again, so the restart after that goes back to normal Windows even if the viewer
    /// never reconnects. The helper is registered to start in Safe Mode, so OneLink stays reachable there.
    /// </summary>
    public static class SafeModeRestart
    {
        private const string SafeBootKey = @"SYSTEM\CurrentControlSet\Control\SafeBoot\Network\OneLinkRemote"; // the helper service

        /// <summary>Marker that we turned Safe Mode on, so we only ever undo our own change.</summary>
        public static string PendingFlagPath
        {
            get { return Path.Combine(UnattendedConfig.Folder, "safeboot-pending.flag"); }
        }

        /// <summary>True when Windows is running in Safe Mode right now.</summary>
        public static bool InSafeMode
        {
            get
            {
                try
                {
                    using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SafeBoot\Option"))
                        return k != null && k.GetValue("OptionValue") != null;
                }
                catch { return false; }
            }
        }

        /// <summary>
        /// Lets the helper start in Safe Mode with networking, marks Safe Mode for the next boot and restarts in
        /// 5 seconds. Returns null on success, or what went wrong (nothing is left changed then).
        /// </summary>
        public static string Restart()
        {
            try
            {
                using (var k = Registry.LocalMachine.CreateSubKey(SafeBootKey))
                    k.SetValue("", "Service", RegistryValueKind.String);
            }
            catch (Exception ex) { return "Couldn't register the OneLink helper for Safe Mode: " + ex.Message; }

            File.WriteAllText(PendingFlagPath, DateTime.UtcNow.ToString("o"));
            int rc = Run("bcdedit.exe", "/set {current} safeboot network");
            if (rc != 0)
            {
                TryDelete(PendingFlagPath);
                return "Windows refused to turn on Safe Mode (bcdedit exit code " + rc + "). BitLocker or Secure Boot policy can block it.";
            }

            rc = Run("shutdown.exe", "/r /t 5 /d p:0:0 /c \"Restart in Safe Mode requested by a OneLink remote session.\"");
            if (rc != 0)
            {
                ClearIfPending();
                return "Windows refused to restart the PC.";
            }
            return null;
        }

        /// <summary>
        /// Called when the helper service starts (and on uninstall): if we turned Safe Mode on, turn it off again so
        /// only one boot is affected.
        /// </summary>
        public static void ClearIfPending()
        {
            if (!File.Exists(PendingFlagPath)) return;
            if (Run("bcdedit.exe", "/deletevalue {current} safeboot") == 0) TryDelete(PendingFlagPath);
        }

        /// <summary>Uninstall: stop starting the helper in Safe Mode and undo a pending Safe Mode boot.</summary>
        public static void Unregister()
        {
            ClearIfPending();
            try { Registry.LocalMachine.DeleteSubKeyTree(SafeBootKey, false); } catch { }
        }

        private static int Run(string exe, string args)
        {
            try
            {
                string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), exe);
                var psi = new ProcessStartInfo(path, args) { UseShellExecute = false, CreateNoWindow = true };
                using (var p = Process.Start(psi))
                {
                    p.WaitForExit(15000);
                    return p.HasExited ? p.ExitCode : -1;
                }
            }
            catch { return -1; }
        }

        private static void TryDelete(string path)
        {
            try { File.Delete(path); } catch { }
        }
    }
}
