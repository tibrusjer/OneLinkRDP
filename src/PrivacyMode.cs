using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;

namespace SecureRdpManager
{
    /// <summary>
    /// Privacy mode on the shared PC: covers every monitor with a black window that Windows leaves out of screen
    /// capture (so the remote viewer still sees the real desktop), and ignores the local mouse and keyboard
    /// (input injected by OneLink still works). Ctrl+Alt+Del always works locally, and everything is undone when
    /// the session ends or OneLink closes.
    /// </summary>
    public sealed class PrivacyMode : IDisposable
    {
        private const uint WDA_NONE = 0x0, WDA_EXCLUDEFROMCAPTURE = 0x11;
        private const int WH_KEYBOARD_LL = 13, WH_MOUSE_LL = 14;
        private const uint LLKHF_INJECTED = 0x10, LLMHF_INJECTED = 0x01;
        private const uint SWP_NOACTIVATE = 0x0010, SWP_SHOWWINDOW = 0x0040;
        private static readonly IntPtr HWND_TOPMOST = new IntPtr(-1);

        private delegate IntPtr LowLevelProc(int nCode, IntPtr wParam, IntPtr lParam);

        [StructLayout(LayoutKind.Sequential)]
        private struct KBDLLHOOKSTRUCT { public uint vkCode, scanCode, flags, time; public IntPtr dwExtraInfo; }

        [StructLayout(LayoutKind.Sequential)]
        private struct MSLLHOOKSTRUCT { public int x, y; public uint mouseData, flags, time; public IntPtr dwExtraInfo; }

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint affinity);
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SetWindowPos(IntPtr hWnd, IntPtr after, int x, int y, int cx, int cy, uint flags);
        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr SetWindowsHookEx(int idHook, LowLevelProc proc, IntPtr hMod, uint threadId);
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool UnhookWindowsHookEx(IntPtr hook);
        [DllImport("user32.dll")]
        private static extern IntPtr CallNextHookEx(IntPtr hook, int nCode, IntPtr wParam, IntPtr lParam);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr GetModuleHandle(string name);

        private readonly List<Window> _covers = new List<Window>();
        private readonly LowLevelProc _keyboardProc;
        private readonly LowLevelProc _mouseProc;
        private IntPtr _keyboardHook, _mouseHook;

        private PrivacyMode()
        {
            _keyboardProc = KeyboardHook;
            _mouseProc = MouseHook;
        }

        /// <summary>
        /// Turns privacy mode on (call on the UI thread). Returns null and a reason if this Windows version can't
        /// keep the cover out of the remote picture (needs Windows 10 version 2004 or later).
        /// </summary>
        public static PrivacyMode TryStart(out string error)
        {
            error = null;
            var p = new PrivacyMode();
            try
            {
                foreach (MonitorDescriptor m in ScreenCapturerFactory.ListMonitors())
                {
                    Window w = p.CreateCover(m);
                    if (w == null)
                    {
                        p.Dispose();
                        error = "This PC's Windows version can't hide the screen from the person at it while still showing it to you (needs Windows 10 version 2004 or later).";
                        return null;
                    }
                    p._covers.Add(w);
                }
                IntPtr module = GetModuleHandle(Process.GetCurrentProcess().MainModule.ModuleName);
                p._keyboardHook = SetWindowsHookEx(WH_KEYBOARD_LL, p._keyboardProc, module, 0);
                p._mouseHook = SetWindowsHookEx(WH_MOUSE_LL, p._mouseProc, module, 0);
                return p;
            }
            catch (Exception ex)
            {
                p.Dispose();
                error = "Could not turn on privacy mode: " + ex.Message;
                return null;
            }
        }

        private Window CreateCover(MonitorDescriptor m)
        {
            var w = new Window
            {
                WindowStyle = WindowStyle.None,
                ResizeMode = ResizeMode.NoResize,
                ShowInTaskbar = false,
                Topmost = true,
                ShowActivated = false,
                Background = Brushes.Black,
                Left = 0,
                Top = 0,
                Width = 100,
                Height = 100,
                Content = new TextBlock
                {
                    Text = "This PC is being used remotely with OneLink.\nThe screen is hidden for privacy.",
                    Foreground = new SolidColorBrush(Color.FromRgb(0x8B, 0x9B, 0xB4)),
                    FontSize = 20,
                    TextAlignment = TextAlignment.Center,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center
                }
            };
            IntPtr hwnd = new WindowInteropHelper(w).EnsureHandle();
            if (!SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE))
            {
                w.Close();
                return null;
            }
            w.Show();
            // Physical pixels, so mixed DPI setups are covered exactly
            SetWindowPos(hwnd, HWND_TOPMOST, m.Left, m.Top, m.Width, m.Height, SWP_NOACTIVATE | SWP_SHOWWINDOW);
            return w;
        }

        private IntPtr KeyboardHook(int nCode, IntPtr wParam, IntPtr lParam)
        {
            if (nCode >= 0)
            {
                var k = (KBDLLHOOKSTRUCT)Marshal.PtrToStructure(lParam, typeof(KBDLLHOOKSTRUCT));
                if ((k.flags & LLKHF_INJECTED) == 0) return new IntPtr(1); // local keyboard: swallow
            }
            return CallNextHookEx(_keyboardHook, nCode, wParam, lParam);
        }

        private IntPtr MouseHook(int nCode, IntPtr wParam, IntPtr lParam)
        {
            if (nCode >= 0)
            {
                var ms = (MSLLHOOKSTRUCT)Marshal.PtrToStructure(lParam, typeof(MSLLHOOKSTRUCT));
                if ((ms.flags & LLMHF_INJECTED) == 0) return new IntPtr(1); // local mouse: swallow
            }
            return CallNextHookEx(_mouseHook, nCode, wParam, lParam);
        }

        public void Dispose()
        {
            if (_keyboardHook != IntPtr.Zero) { UnhookWindowsHookEx(_keyboardHook); _keyboardHook = IntPtr.Zero; }
            if (_mouseHook != IntPtr.Zero) { UnhookWindowsHookEx(_mouseHook); _mouseHook = IntPtr.Zero; }
            foreach (Window w in _covers) { try { w.Close(); } catch { } }
            _covers.Clear();
        }
    }
}
