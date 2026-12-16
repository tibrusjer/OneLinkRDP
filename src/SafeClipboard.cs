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
    /// <summary>
    /// Raises TextCopied when the local user copies text (WM_CLIPBOARDUPDATE via
    /// AddClipboardFormatListener on the given window). Text that we put on the clipboard ourselves
    /// with SetFromRemote is not echoed back, so the two PCs never ping-pong the same text.
    /// </summary>
    public sealed class ClipboardWatcher : IDisposable
    {
        private const int WM_CLIPBOARDUPDATE = 0x031D;

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool AddClipboardFormatListener(IntPtr hwnd);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool RemoveClipboardFormatListener(IntPtr hwnd);

        private readonly Window _window;
        private HwndSource _source;
        private IntPtr _hwnd;
        private string _lastRemoteText;
        private string _lastSentText;

        public event Action<string> TextCopied;

        /// <summary>When false, local copies are ignored and SetFromRemote does nothing.</summary>
        public bool Enabled { get; set; }

        public ClipboardWatcher(Window window)
        {
            _window = window;
            Enabled = true;
            if (new WindowInteropHelper(window).Handle != IntPtr.Zero)
                Attach();
            else
                window.SourceInitialized += (s, e) => Attach();
        }

        private void Attach()
        {
            _hwnd = new WindowInteropHelper(_window).Handle;
            _source = HwndSource.FromHwnd(_hwnd);
            if (_source == null) return;
            _source.AddHook(WndProc);
            AddClipboardFormatListener(_hwnd);
        }

        private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
        {
            if (msg == WM_CLIPBOARDUPDATE && Enabled)
            {
                // Read after the current message so the owner has finished writing the clipboard.
                _window.Dispatcher.BeginInvoke(new Action(ReadAndRaise));
            }
            return IntPtr.Zero;
        }

        private void ReadAndRaise()
        {
            if (!Enabled) return;
            string text;
            if (!SafeClipboard.TryGetText(out text) || string.IsNullOrEmpty(text)) return;
            if (text == _lastRemoteText || text == _lastSentText) return;
            _lastSentText = text;
            var h = TextCopied;
            if (h != null) h(text);
        }

        /// <summary>Puts text that came from the other PC on the local clipboard. Call on the UI thread.</summary>
        public bool SetFromRemote(string text)
        {
            if (!Enabled || text == null) return false;
            _lastRemoteText = text;
            _lastSentText = text;
            return SafeClipboard.TrySetText(text, _window);
        }

        public void Dispose()
        {
            if (_hwnd != IntPtr.Zero)
            {
                try { RemoveClipboardFormatListener(_hwnd); } catch { }
            }
            if (_source != null)
            {
                try { _source.RemoveHook(WndProc); } catch { }
                _source = null;
            }
            _hwnd = IntPtr.Zero;
        }
    }
}
