using System;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows;
using System.Windows.Interop;

namespace SecureRdpManager
{
    /// <summary>
    /// Fast, non-blocking clipboard helper that tries direct Win32 SetClipboardData first
    /// (sub-millisecond, avoids WPF's blocking OLE flush contention with rdpclip.exe)
    /// and never throws on clipboard lock.
    /// </summary>
    public static class SafeClipboard
    {
        private const uint CF_UNICODETEXT = 13;
        private const uint GMEM_MOVEABLE = 0x0002;

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool OpenClipboard(IntPtr hWndNewOwner);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool CloseClipboard();

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool EmptyClipboard();

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr SetClipboardData(uint uFormat, IntPtr hMem);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GlobalAlloc(uint uFlags, UIntPtr dwBytes);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GlobalLock(IntPtr hMem);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GlobalUnlock(IntPtr hMem);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GlobalFree(IntPtr hMem);

        public static bool TrySetText(string text, Window owner = null)
        {
            if (text == null) text = "";

            IntPtr hwnd = IntPtr.Zero;
            if (owner != null)
            {
                try { hwnd = new WindowInteropHelper(owner).Handle; }
                catch { hwnd = IntPtr.Zero; }
            }

            // 1. Direct Win32 clipboard API first (fast, avoids OLE OleFlushClipboard stalls)
            for (int attempt = 0; attempt < 3; attempt++)
            {
                if (TryWin32SetUnicodeText(hwnd, text))
                    return true;
                Thread.Sleep(15);
            }

            // 2. Quick non-flushing WPF fallback (copy=false avoids OleFlushClipboard hang)
            try
            {
                Clipboard.SetDataObject(text, false);
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static bool TryGetText(out string text)
        {
            text = "";
            for (int attempt = 0; attempt < 3; attempt++)
            {
                try
                {
                    if (!Clipboard.ContainsText())
                        return false;
                    text = Clipboard.GetText() ?? "";
                    return true;
                }
                catch
                {
                    Thread.Sleep(15);
                }
            }
            return false;
        }

        private static bool TryWin32SetUnicodeText(IntPtr hwnd, string text)
        {
            if (!OpenClipboard(hwnd))
                return false;

            IntPtr hGlobal = IntPtr.Zero;
            bool transferredToSystem = false;
            try
            {
                EmptyClipboard();
                int bytes = (text.Length + 1) * 2;
                hGlobal = GlobalAlloc(GMEM_MOVEABLE, (UIntPtr)bytes);
                if (hGlobal == IntPtr.Zero)
                    return false;

                IntPtr target = GlobalLock(hGlobal);
                if (target == IntPtr.Zero)
                    return false;

                try
                {
                    Marshal.Copy(text.ToCharArray(), 0, target, text.Length);
                    Marshal.WriteInt16(target, text.Length * 2, 0); // null terminator
                }
                finally
                {
                    GlobalUnlock(hGlobal);
                }

                if (SetClipboardData(CF_UNICODETEXT, hGlobal) != IntPtr.Zero)
                {
                    transferredToSystem = true;
                    return true;
                }
                return false;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (!transferredToSystem && hGlobal != IntPtr.Zero)
                    GlobalFree(hGlobal);
                CloseClipboard();
            }
        }
    }
}
