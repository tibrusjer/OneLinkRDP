using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace SecureRdpManager
{
    /// <summary>One Xbox-style controller state (same layout as XINPUT_GAMEPAD).</summary>
    public struct GamepadState
    {
        public ushort Buttons;
        public byte LeftTrigger;
        public byte RightTrigger;
        public short ThumbLX;
        public short ThumbLY;
        public short ThumbRX;
        public short ThumbRY;

        public bool SameAs(GamepadState o)
        {
            return Buttons == o.Buttons && LeftTrigger == o.LeftTrigger && RightTrigger == o.RightTrigger &&
                   ThumbLX == o.ThumbLX && ThumbLY == o.ThumbLY && ThumbRX == o.ThumbRX && ThumbRY == o.ThumbRY;
        }
    }

    public static class GamepadCodec
    {
        public const int MaxPads = 4;

        /// <summary>[pad][buttons u16][LT][RT][LX i16][LY][RX][RY] = 13 bytes</summary>
        public static byte[] Encode(int pad, GamepadState s)
        {
            byte[] b = new byte[13];
            b[0] = (byte)pad;
            b[1] = (byte)s.Buttons; b[2] = (byte)(s.Buttons >> 8);
            b[3] = s.LeftTrigger; b[4] = s.RightTrigger;
            W(b, 5, s.ThumbLX); W(b, 7, s.ThumbLY); W(b, 9, s.ThumbRX); W(b, 11, s.ThumbRY);
            return b;
        }

        public static bool TryDecode(byte[] b, out int pad, out GamepadState s)
        {
            pad = 0; s = new GamepadState();
            if (b == null || b.Length < 13 || b[0] >= MaxPads) return false;
            pad = b[0];
            s.Buttons = (ushort)(b[1] | (b[2] << 8));
            s.LeftTrigger = b[3]; s.RightTrigger = b[4];
            s.ThumbLX = R(b, 5); s.ThumbLY = R(b, 7); s.ThumbRX = R(b, 9); s.ThumbRY = R(b, 11);
            return true;
        }

        private static void W(byte[] b, int o, short v) { b[o] = (byte)v; b[o + 1] = (byte)(v >> 8); }
        private static short R(byte[] b, int o) { return (short)(b[o] | (b[o + 1] << 8)); }
    }

    /// <summary>Reads physical controllers on the viewer PC through XInput.</summary>
    public static class XInputReader
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct XINPUT_STATE
        {
            public uint dwPacketNumber;
            public ushort wButtons;
            public byte bLeftTrigger;
            public byte bRightTrigger;
            public short sThumbLX;
            public short sThumbLY;
            public short sThumbRX;
            public short sThumbRY;
        }

        [DllImport("xinput1_4.dll", EntryPoint = "XInputGetState")]
        private static extern int GetState14(int index, out XINPUT_STATE state);

        [DllImport("xinput9_1_0.dll", EntryPoint = "XInputGetState")]
        private static extern int GetState910(int index, out XINPUT_STATE state);

        private static int _api; // 0 = unknown, 1 = 1_4, 2 = 9_1_0, -1 = none

        /// <summary>True and the state if controller `index` (0-3) is connected.</summary>
        public static bool TryGetState(int index, out GamepadState state)
        {
            state = new GamepadState();
            XINPUT_STATE s;
            int r;
            try
            {
                if (_api == -1) return false;
                if (_api == 0 || _api == 1)
                {
                    try { r = GetState14(index, out s); _api = 1; }
                    catch (DllNotFoundException) { _api = 2; r = GetState910(index, out s); }
                }
                else r = GetState910(index, out s);
            }
            catch (DllNotFoundException) { _api = -1; return false; }
            catch (EntryPointNotFoundException) { _api = -1; return false; }
            if (r != 0) return false; // ERROR_DEVICE_NOT_CONNECTED
            state.Buttons = s.wButtons;
            state.LeftTrigger = s.bLeftTrigger;
            state.RightTrigger = s.bRightTrigger;
            state.ThumbLX = s.sThumbLX;
            state.ThumbLY = s.sThumbLY;
            state.ThumbRX = s.sThumbRX;
            state.ThumbRY = s.sThumbRY;
            return true;
        }
    }

    /// <summary>
    /// Virtual Xbox 360 controllers on the host through the ViGEmBus driver (talks to the driver directly, so
    /// no extra DLL ships with OneLink). Without the driver installed, IsAvailable is false.
    /// </summary>
    public sealed class VirtualGamepads : IDisposable
    {
        private static readonly Guid GUID_DEVINTERFACE_BUSENUM_VIGEM = new Guid("96E42B22-F5E9-42F8-B043-ED0F932F014F");
        private const uint FILE_DEVICE_BUS_EXTENDER = 0x2A;
        private const uint FILE_WRITE_DATA = 2;
        private const uint IoctlBase = 0x801;
        private static uint Ctl(uint function) { return (FILE_DEVICE_BUS_EXTENDER << 16) | (FILE_WRITE_DATA << 14) | (function << 2); }
        private static readonly uint IOCTL_VIGEM_PLUGIN_TARGET = Ctl(IoctlBase + 0x000);
        private static readonly uint IOCTL_VIGEM_UNPLUG_TARGET = Ctl(IoctlBase + 0x001);
        private static readonly uint IOCTL_VIGEM_CHECK_VERSION = Ctl(IoctlBase + 0x002);
        private static readonly uint IOCTL_VIGEM_WAIT_DEVICE_READY = Ctl(IoctlBase + 0x003);
        private static readonly uint IOCTL_XUSB_SUBMIT_REPORT = Ctl(IoctlBase + 0x201);
        private const int ERROR_INVALID_PARAMETER = 87;

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        private static extern int CM_Get_Device_Interface_List_Size(out uint len, ref Guid iface, string deviceId, uint flags);

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        private static extern int CM_Get_Device_Interface_List(ref Guid iface, string deviceId, char[] buffer, uint len, uint flags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(SafeFileHandle dev, uint code, byte[] inBuf, int inSize, IntPtr outBuf, int outSize, out int returned, IntPtr overlapped);

        private SafeFileHandle _bus;
        private readonly uint[] _serials = new uint[GamepadCodec.MaxPads];
        private readonly object _lock = new object();
        private uint _nextSerial = 1;

        public static bool IsAvailable()
        {
            try { return FindBusPath() != null; }
            catch { return false; }
        }

        private static string FindBusPath()
        {
            Guid g = GUID_DEVINTERFACE_BUSENUM_VIGEM;
            uint len;
            if (CM_Get_Device_Interface_List_Size(out len, ref g, null, 0) != 0 || len <= 1) return null;
            char[] buf = new char[len];
            if (CM_Get_Device_Interface_List(ref g, null, buf, len, 0) != 0) return null;
            string first = new string(buf).Split('\0')[0];
            return string.IsNullOrEmpty(first) ? null : first;
        }

        public static VirtualGamepads TryOpen(out string error)
        {
            error = null;
            try
            {
                string path = FindBusPath();
                if (path == null) { error = "The ViGEmBus controller driver is not installed on this PC."; return null; }
                SafeFileHandle h = CreateFile(path, 0xC0000000 /* GENERIC_READ|WRITE */, 3 /* share read|write */, IntPtr.Zero, 3 /* OPEN_EXISTING */, 0x80, IntPtr.Zero);
                if (h.IsInvalid) { error = "Could not open the ViGEmBus driver (" + new Win32Exception(Marshal.GetLastWin32Error()).Message + ")."; return null; }
                var v = new VirtualGamepads { _bus = h };
                byte[] check = Pack(8, 1); // VIGEM_CHECK_VERSION { Size, Version = VIGEM_COMMON_VERSION }
                int ret;
                if (!DeviceIoControl(h, IOCTL_VIGEM_CHECK_VERSION, check, check.Length, IntPtr.Zero, 0, out ret, IntPtr.Zero))
                {
                    h.Dispose();
                    error = "The installed ViGEmBus driver version isn't supported.";
                    return null;
                }
                return v;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return null;
            }
        }

        private static byte[] Pack(params uint[] values)
        {
            byte[] b = new byte[values.Length * 4];
            for (int i = 0; i < values.Length; i++) Buffer.BlockCopy(BitConverter.GetBytes(values[i]), 0, b, i * 4, 4);
            return b;
        }

        /// <summary>Sends a controller state, plugging in a virtual Xbox 360 controller for that pad on first use.</summary>
        public bool Submit(int pad, GamepadState s)
        {
            if (pad < 0 || pad >= GamepadCodec.MaxPads) return false;
            lock (_lock)
            {
                if (_bus == null || _bus.IsInvalid) return false;
                if (_serials[pad] == 0 && !PlugIn(pad)) return false;

                // XUSB_SUBMIT_REPORT { Size, SerialNo, XUSB_REPORT (12 bytes) }
                byte[] r = new byte[20];
                Buffer.BlockCopy(BitConverter.GetBytes(20u), 0, r, 0, 4);
                Buffer.BlockCopy(BitConverter.GetBytes(_serials[pad]), 0, r, 4, 4);
                byte[] rep = GamepadCodec.Encode(pad, s);
                Buffer.BlockCopy(rep, 1, r, 8, 12);
                int ret;
                return DeviceIoControl(_bus, IOCTL_XUSB_SUBMIT_REPORT, r, r.Length, IntPtr.Zero, 0, out ret, IntPtr.Zero);
            }
        }

        private bool PlugIn(int pad)
        {
            for (int attempt = 0; attempt < 16; attempt++)
            {
                uint serial = _nextSerial++;
                // VIGEM_PLUGIN_TARGET { Size = 16, SerialNo, TargetType = Xbox360Wired (0), VendorId = 0, ProductId = 0 }
                byte[] plug = Pack(16, serial, 0, 0);
                int ret;
                if (!DeviceIoControl(_bus, IOCTL_VIGEM_PLUGIN_TARGET, plug, plug.Length, IntPtr.Zero, 0, out ret, IntPtr.Zero))
                    continue; // serial in use by another app: try the next
                byte[] wait = Pack(8, serial);
                if (!DeviceIoControl(_bus, IOCTL_VIGEM_WAIT_DEVICE_READY, wait, wait.Length, IntPtr.Zero, 0, out ret, IntPtr.Zero) &&
                    Marshal.GetLastWin32Error() != ERROR_INVALID_PARAMETER) // older drivers don't know this request
                {
                    Unplug(serial);
                    return false;
                }
                _serials[pad] = serial;
                return true;
            }
            return false;
        }

        private void Unplug(uint serial)
        {
            byte[] un = Pack(8, serial);
            int ret;
            DeviceIoControl(_bus, IOCTL_VIGEM_UNPLUG_TARGET, un, un.Length, IntPtr.Zero, 0, out ret, IntPtr.Zero);
        }

        public int ConnectedCount
        {
            get { lock (_lock) { int n = 0; foreach (uint s in _serials) if (s != 0) n++; return n; } }
        }

        public void Dispose()
        {
            lock (_lock)
            {
                if (_bus == null) return;
                for (int i = 0; i < _serials.Length; i++)
                {
                    if (_serials[i] != 0) { try { Unplug(_serials[i]); } catch { } _serials[i] = 0; }
                }
                _bus.Dispose();
                _bus = null;
            }
        }
    }
}
