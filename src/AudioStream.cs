using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;

namespace SecureRdpManager
{
    /// <summary>PCM helpers for game sound: format conversion to 16-bit stereo and linear resampling.</summary>
    public static class PcmConverter
    {
        /// <summary>
        /// Converts interleaved device audio (float32 or int16/24/32, any channel count) to 16-bit stereo,
        /// appending to dst. Mono is duplicated; extra channels beyond front left/right are dropped.
        /// </summary>
        public static void ToStereo16(byte[] src, int srcOffset, int frames, int channels, int bitsPerSample, bool isFloat, List<short> dst)
        {
            int bytesPerSample = bitsPerSample / 8;
            int frameBytes = bytesPerSample * channels;
            for (int f = 0; f < frames; f++)
            {
                int o = srcOffset + f * frameBytes;
                short l = ReadSample(src, o, bitsPerSample, isFloat);
                short r = channels > 1 ? ReadSample(src, o + bytesPerSample, bitsPerSample, isFloat) : l;
                dst.Add(l);
                dst.Add(r);
            }
        }

        private static short ReadSample(byte[] b, int o, int bits, bool isFloat)
        {
            if (isFloat && bits == 32)
            {
                float v = BitConverter.ToSingle(b, o);
                if (v > 1f) v = 1f; else if (v < -1f) v = -1f;
                return (short)(v * 32767f);
            }
            if (bits == 16) return (short)(b[o] | (b[o + 1] << 8));
            if (bits == 24) return (short)(b[o + 1] | (b[o + 2] << 8));
            if (bits == 32) return (short)(b[o + 2] | (b[o + 3] << 8));
            return 0;
        }

        /// <summary>
        /// Linear resampler for interleaved 16-bit stereo. Keeps its position between calls so chunk edges
        /// don't click.
        /// </summary>
        public sealed class StereoResampler
        {
            private readonly double _step;
            private double _pos;
            private short _lastL, _lastR;
            private bool _primed;

            public StereoResampler(int fromRate, int toRate)
            {
                _step = (double)fromRate / toRate;
            }

            public bool IsPassThrough { get { return Math.Abs(_step - 1.0) < 1e-9; } }

            public List<short> Process(List<short> input)
            {
                if (IsPassThrough) return input;
                int frames = input.Count / 2;
                var output = new List<short>((int)(frames / _step) * 2 + 4);
                if (frames == 0) return output;
                if (!_primed) { _lastL = input[0]; _lastR = input[1]; _primed = true; }
                // Position -1 refers to the last frame of the previous chunk
                while (_pos < frames - 1)
                {
                    int i = (int)Math.Floor(_pos);
                    double t = _pos - i;
                    short l0 = i < 0 ? _lastL : input[i * 2], r0 = i < 0 ? _lastR : input[i * 2 + 1];
                    short l1 = input[(i + 1) * 2], r1 = input[(i + 1) * 2 + 1];
                    output.Add((short)(l0 + (l1 - l0) * t));
                    output.Add((short)(r0 + (r1 - r0) * t));
                    _pos += _step;
                }
                _pos -= frames;
                _lastL = input[(frames - 1) * 2];
                _lastR = input[(frames - 1) * 2 + 1];
                return output;
            }
        }

        /// <summary>AudioSpecificConfig for AAC-LC (2 bytes).</summary>
        public static byte[] AacLcConfig(int sampleRate, int channels)
        {
            int[] rates = { 96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000 };
            int idx = Array.IndexOf(rates, sampleRate);
            if (idx < 0) throw new ArgumentException("Unsupported AAC sample rate " + sampleRate);
            int v = (2 << 11) | (idx << 7) | (channels << 3);
            return new[] { (byte)(v >> 8), (byte)(v & 0xFF) };
        }
    }

    /// <summary>Captures what the PC is playing (WASAPI loopback on the default output device).</summary>
    public sealed class LoopbackCapture : IDisposable
    {
        private static readonly Guid CLSID_MMDeviceEnumerator = new Guid("BCDE0395-E52F-467C-8E3D-C4579291692E");
        private static readonly Guid IID_IMMDeviceEnumerator = new Guid("A95664D2-9614-4F35-A746-DE8DB63617E6");
        private static readonly Guid IID_IAudioClient = new Guid("1CB9AD4C-DBFA-4c32-B178-C2F568A703B2");
        private static readonly Guid IID_IAudioCaptureClient = new Guid("C8ADBD64-E71E-48a0-A4DE-185C395CD317");
        private static readonly Guid KSDATAFORMAT_SUBTYPE_IEEE_FLOAT = new Guid("00000003-0000-0010-8000-00aa00389b71");
        private const uint AUDCLNT_STREAMFLAGS_LOOPBACK = 0x00020000;
        private const uint AUDCLNT_BUFFERFLAGS_SILENT = 0x2;

        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetDefaultEndpointFn(IntPtr self, int dataFlow, int role, out IntPtr device);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int ActivateFn(IntPtr self, ref Guid iid, uint clsCtx, IntPtr activationParams, out IntPtr obj);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int InitializeFn(IntPtr self, int shareMode, uint flags, long bufferDuration, long periodicity, IntPtr format, IntPtr sessionGuid);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetMixFormatFn(IntPtr self, out IntPtr format);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int NoArgFn(IntPtr self);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetServiceFn(IntPtr self, ref Guid iid, out IntPtr obj);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetBufferFn(IntPtr self, out IntPtr data, out uint frames, out uint flags, out ulong devicePos, out ulong qpcPos);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int ReleaseBufferFn(IntPtr self, uint frames);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetNextPacketSizeFn(IntPtr self, out uint frames);

        private IntPtr _enumerator, _device, _client, _capture;
        private GetBufferFn _getBuffer;
        private ReleaseBufferFn _releaseBuffer;
        private GetNextPacketSizeFn _nextPacket;
        private byte[] _scratch = new byte[0];

        public int SampleRate { get; private set; }
        public int Channels { get; private set; }
        public int BitsPerSample { get; private set; }
        public bool IsFloat { get; private set; }

        private static T Method<T>(IntPtr obj, int slot) where T : class
        {
            IntPtr vtable = Marshal.ReadIntPtr(obj);
            return Marshal.GetDelegateForFunctionPointer(Marshal.ReadIntPtr(vtable, slot * IntPtr.Size), typeof(T)) as T;
        }

        public static LoopbackCapture TryCreate(out string error)
        {
            error = null;
            var c = new LoopbackCapture();
            try
            {
                c.Init();
                return c;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                c.Dispose();
                return null;
            }
        }

        private void Init()
        {
            MfInterop.CoInitializeEx(IntPtr.Zero, 0);
            Guid clsid = CLSID_MMDeviceEnumerator, iid = IID_IMMDeviceEnumerator;
            MfInterop.Check(MfInterop.CoCreateInstance(ref clsid, IntPtr.Zero, 1, ref iid, out _enumerator), "Create MMDeviceEnumerator");
            MfInterop.Check(Method<GetDefaultEndpointFn>(_enumerator, 4)(_enumerator, 0 /* eRender */, 0 /* eConsole */, out _device), "No speakers or headphones");
            Guid iidClient = IID_IAudioClient;
            MfInterop.Check(Method<ActivateFn>(_device, 3)(_device, ref iidClient, 1 /* CLSCTX_INPROC_SERVER */, IntPtr.Zero, out _client), "Activate IAudioClient");

            IntPtr fmt;
            MfInterop.Check(Method<GetMixFormatFn>(_client, 8)(_client, out fmt), "GetMixFormat");
            try
            {
                ushort tag = (ushort)Marshal.ReadInt16(fmt, 0);
                Channels = Marshal.ReadInt16(fmt, 2);
                SampleRate = Marshal.ReadInt32(fmt, 4);
                BitsPerSample = Marshal.ReadInt16(fmt, 14);
                IsFloat = tag == 3;
                if (tag == 0xFFFE)
                {
                    byte[] g = new byte[16];
                    Marshal.Copy(new IntPtr(fmt.ToInt64() + 24), g, 0, 16);
                    IsFloat = new Guid(g) == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT;
                }
                // 200 ms buffer, polled every ~10 ms
                MfInterop.Check(Method<InitializeFn>(_client, 3)(_client, 0, AUDCLNT_STREAMFLAGS_LOOPBACK, 2000000, 0, fmt, IntPtr.Zero), "Initialize loopback");
            }
            finally { MfInterop.CoTaskMemFree(fmt); }

            Guid iidCap = IID_IAudioCaptureClient;
            MfInterop.Check(Method<GetServiceFn>(_client, 14)(_client, ref iidCap, out _capture), "GetService(IAudioCaptureClient)");
            _getBuffer = Method<GetBufferFn>(_capture, 3);
            _releaseBuffer = Method<ReleaseBufferFn>(_capture, 4);
            _nextPacket = Method<GetNextPacketSizeFn>(_capture, 5);
            MfInterop.Check(Method<NoArgFn>(_client, 10)(_client), "Start loopback");
        }

        /// <summary>Appends all captured audio as 16-bit stereo. Returns false if the device went away.</summary>
        public bool Read(List<short> stereo16)
        {
            for (int guard = 0; guard < 64; guard++)
            {
                uint packet;
                int hr = _nextPacket(_capture, out packet);
                if (hr < 0) return false;
                if (packet == 0) return true;

                IntPtr data; uint frames, flags; ulong pos, qpc;
                hr = _getBuffer(_capture, out data, out frames, out flags, out pos, out qpc);
                if (hr < 0) return false;
                try
                {
                    if ((flags & AUDCLNT_BUFFERFLAGS_SILENT) != 0)
                    {
                        for (int i = 0; i < frames * 2; i++) stereo16.Add(0);
                    }
                    else
                    {
                        int bytes = (int)frames * Channels * BitsPerSample / 8;
                        if (_scratch.Length < bytes) _scratch = new byte[bytes];
                        Marshal.Copy(data, _scratch, 0, bytes);
                        PcmConverter.ToStereo16(_scratch, 0, (int)frames, Channels, BitsPerSample, IsFloat, stereo16);
                    }
                }
                finally { _releaseBuffer(_capture, frames); }
            }
            return true;
        }

        public void Dispose()
        {
            if (_client != IntPtr.Zero) { try { Method<NoArgFn>(_client, 11)(_client); } catch { } }
            MfInterop.Release(ref _capture);
            MfInterop.Release(ref _client);
            MfInterop.Release(ref _device);
            MfInterop.Release(ref _enumerator);
        }
    }

    /// <summary>AAC-LC encoder (Media Foundation), 16-bit stereo PCM in, raw AAC frames out.</summary>
    public sealed class AacEncoder : MfTransformBase
    {
        private int _rate;
        private long _samples;

        public int SampleRate { get { return _rate; } }

        public static AacEncoder TryCreate(int sampleRate, int bytesPerSecond, out string error)
        {
            error = null;
            var e = new AacEncoder { _rate = sampleRate };
            try
            {
                MfInterop.EnsureStarted();
                Guid clsid = MfInterop.CLSID_AACMFTEncoder, iid = MfInterop.IID_IMFTransform;
                MfInterop.Check(MfInterop.CoCreateInstance(ref clsid, IntPtr.Zero, 1, ref iid, out e.Mft), "Create AAC encoder");
                e.InitStreams();

                IntPtr outType = CreateAudioType(MfInterop.MFAudioFormat_AAC, sampleRate);
                try
                {
                    MfInterop.SetUInt32(outType, MfInterop.MF_MT_AUDIO_AVG_BYTES_PER_SECOND, (uint)bytesPerSecond);
                    MfInterop.SetUInt32(outType, MfInterop.MF_MT_AAC_PAYLOAD_TYPE, 0);
                    MfInterop.Check(MfInterop.SetOutputType(e.Mft, e.OutId, outType), "Set AAC output type");
                }
                finally { MfInterop.Release(ref outType); }

                IntPtr inType = CreateAudioType(MfInterop.MFAudioFormat_PCM, sampleRate);
                try
                {
                    MfInterop.SetUInt32(inType, MfInterop.MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
                    MfInterop.SetUInt32(inType, MfInterop.MF_MT_AUDIO_AVG_BYTES_PER_SECOND, (uint)(sampleRate * 4));
                    MfInterop.Check(MfInterop.SetInputType(e.Mft, e.InId, inType), "Set PCM input type");
                }
                finally { MfInterop.Release(ref inType); }

                e.RefreshOutputInfo();
                e.BeginStreaming();
                return e;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                e.Dispose();
                return null;
            }
        }

        internal static IntPtr CreateAudioType(Guid subtype, int sampleRate)
        {
            IntPtr t;
            MfInterop.Check(MfInterop.MFCreateMediaType(out t), "MFCreateMediaType");
            MfInterop.SetGuid(t, MfInterop.MF_MT_MAJOR_TYPE, MfInterop.MFMediaType_Audio);
            MfInterop.SetGuid(t, MfInterop.MF_MT_SUBTYPE, subtype);
            MfInterop.SetUInt32(t, MfInterop.MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
            MfInterop.SetUInt32(t, MfInterop.MF_MT_AUDIO_SAMPLES_PER_SECOND, (uint)sampleRate);
            MfInterop.SetUInt32(t, MfInterop.MF_MT_AUDIO_NUM_CHANNELS, 2);
            return t;
        }

        protected override void OnStreamChange() { }

        /// <summary>Encodes interleaved stereo samples; returns zero or more complete AAC frames.</summary>
        public List<byte[]> Encode(short[] stereo, int count)
        {
            var frames = new List<byte[]>();
            if (count <= 0) return frames;
            byte[] bytes = new byte[count * 2];
            Buffer.BlockCopy(stereo, 0, bytes, 0, bytes.Length);
            long t = _samples * 10000000L / _rate;
            long d = (count / 2) * 10000000L / _rate;
            _samples += count / 2;
            IntPtr sample = MfInterop.CreateSample(bytes, 0, bytes.Length, t, d);
            try
            {
                Process(sample, (buf, n) =>
                {
                    byte[] f = new byte[n];
                    Buffer.BlockCopy(buf, 0, f, 0, n);
                    frames.Add(f);
                }, 0);
            }
            finally { MfInterop.Release(ref sample); }
            return frames;
        }
    }

    /// <summary>AAC-LC decoder (Media Foundation), raw AAC frames in, 16-bit stereo PCM out.</summary>
    public sealed class AacDecoder : MfTransformBase
    {
        private long _frames;
        private int _rate;

        public static AacDecoder TryCreate(int sampleRate, out string error)
        {
            error = null;
            var d = new AacDecoder { _rate = sampleRate };
            try
            {
                MfInterop.EnsureStarted();
                Guid clsid = MfInterop.CLSID_CMSAACDecMFT, iid = MfInterop.IID_IMFTransform;
                MfInterop.Check(MfInterop.CoCreateInstance(ref clsid, IntPtr.Zero, 1, ref iid, out d.Mft), "Create AAC decoder");
                d.InitStreams();

                IntPtr inType = AacEncoder.CreateAudioType(MfInterop.MFAudioFormat_AAC, sampleRate);
                try
                {
                    MfInterop.SetUInt32(inType, MfInterop.MF_MT_AAC_PAYLOAD_TYPE, 0);
                    MfInterop.SetUInt32(inType, MfInterop.MF_MT_AAC_AUDIO_PROFILE_LEVEL_INDICATION, 0x29);
                    // HEAACWAVEINFO tail (payload type 0 = raw, profile 0xFE = unspecified) + AudioSpecificConfig
                    byte[] asc = PcmConverter.AacLcConfig(sampleRate, 2);
                    byte[] user = new byte[12 + asc.Length];
                    user[2] = 0xFE;
                    Buffer.BlockCopy(asc, 0, user, 12, asc.Length);
                    MfInterop.SetBlob(inType, MfInterop.MF_MT_USER_DATA, user);
                    MfInterop.Check(MfInterop.SetInputType(d.Mft, d.InId, inType), "Set AAC input type");
                }
                finally { MfInterop.Release(ref inType); }

                d.SelectPcmOutput();
                d.RefreshOutputInfo();
                d.BeginStreaming();
                return d;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                d.Dispose();
                return null;
            }
        }

        private void SelectPcmOutput()
        {
            for (uint i = 0; ; i++)
            {
                IntPtr t;
                if (MfInterop.GetOutputAvailableType(Mft, OutId, i, out t) < 0 || t == IntPtr.Zero)
                    throw new InvalidOperationException("AAC decoder offers no 16-bit PCM output.");
                try
                {
                    uint bits;
                    if (MfInterop.GetGuidOrEmpty(t, MfInterop.MF_MT_SUBTYPE) == MfInterop.MFAudioFormat_PCM &&
                        MfInterop.TryGetUInt32(t, MfInterop.MF_MT_AUDIO_BITS_PER_SAMPLE, out bits) && bits == 16)
                    {
                        MfInterop.Check(MfInterop.SetOutputType(Mft, OutId, t), "Set PCM output type");
                        return;
                    }
                }
                finally { MfInterop.Release(ref t); }
            }
        }

        protected override void OnStreamChange()
        {
            SelectPcmOutput();
        }

        /// <summary>Decodes one AAC frame; returns PCM bytes (16-bit stereo), possibly empty.</summary>
        public byte[] Decode(byte[] data, int offset, int length)
        {
            long t = _frames * 1024L * 10000000L / _rate;
            _frames++;
            IntPtr sample = MfInterop.CreateSample(data, offset, length, t, 1024L * 10000000L / _rate);
            var output = new System.IO.MemoryStream();
            try
            {
                Process(sample, (buf, n) => output.Write(buf, 0, n), 0);
            }
            finally { MfInterop.Release(ref sample); }
            return output.ToArray();
        }
    }

    /// <summary>
    /// Plays 16-bit stereo PCM with waveOut, keeping the queue short: when more than MaxQueuedMs is waiting
    /// (network burst or clock drift), new audio is dropped so sound stays in sync with the picture.
    /// </summary>
    public sealed class WaveOutPlayer : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct WAVEFORMATEX
        {
            public ushort wFormatTag;
            public ushort nChannels;
            public uint nSamplesPerSec;
            public uint nAvgBytesPerSec;
            public ushort nBlockAlign;
            public ushort wBitsPerSample;
            public ushort cbSize;
        }

        [DllImport("winmm.dll")] private static extern int waveOutOpen(out IntPtr hwo, uint deviceId, ref WAVEFORMATEX fmt, IntPtr callback, IntPtr instance, uint flags);
        [DllImport("winmm.dll")] private static extern int waveOutPrepareHeader(IntPtr hwo, IntPtr hdr, uint size);
        [DllImport("winmm.dll")] private static extern int waveOutUnprepareHeader(IntPtr hwo, IntPtr hdr, uint size);
        [DllImport("winmm.dll")] private static extern int waveOutWrite(IntPtr hwo, IntPtr hdr, uint size);
        [DllImport("winmm.dll")] private static extern int waveOutReset(IntPtr hwo);
        [DllImport("winmm.dll")] private static extern int waveOutClose(IntPtr hwo);

        private const int HeaderSize = 48; // WAVEHDR on x64
        private const int SlotCount = 32;
        private const int SlotBytes = 16384;
        public const int MaxQueuedMs = 160;
        private const int StartBufferMs = 40;

        private IntPtr _hwo;
        private readonly IntPtr[] _headers = new IntPtr[SlotCount];
        private readonly IntPtr[] _data = new IntPtr[SlotCount];
        private readonly bool[] _inUse = new bool[SlotCount];
        private readonly int[] _ms = new int[SlotCount];
        private readonly int _bytesPerMs;
        private readonly object _lock = new object();
        private readonly List<byte> _startBuffer = new List<byte>();
        private bool _started;

        public int DroppedChunks { get; private set; }

        public WaveOutPlayer(int sampleRate)
        {
            var fmt = new WAVEFORMATEX
            {
                wFormatTag = 1,
                nChannels = 2,
                nSamplesPerSec = (uint)sampleRate,
                wBitsPerSample = 16,
                nBlockAlign = 4,
                nAvgBytesPerSec = (uint)(sampleRate * 4),
                cbSize = 0
            };
            int r = waveOutOpen(out _hwo, 0xFFFFFFFF /* WAVE_MAPPER */, ref fmt, IntPtr.Zero, IntPtr.Zero, 0);
            if (r != 0) throw new InvalidOperationException("Could not open the speakers (waveOut error " + r + ").");
            _bytesPerMs = sampleRate * 4 / 1000;
            for (int i = 0; i < SlotCount; i++)
            {
                _headers[i] = Marshal.AllocHGlobal(HeaderSize);
                _data[i] = Marshal.AllocHGlobal(SlotBytes);
            }
        }

        public int QueuedMs
        {
            get
            {
                lock (_lock)
                {
                    Reap();
                    int ms = 0;
                    for (int i = 0; i < SlotCount; i++) if (_inUse[i]) ms += _ms[i];
                    return ms;
                }
            }
        }

        private void Reap()
        {
            for (int i = 0; i < SlotCount; i++)
            {
                if (!_inUse[i]) continue;
                uint flags = (uint)Marshal.ReadInt32(_headers[i], 24);
                if ((flags & 1) != 0) // WHDR_DONE
                {
                    waveOutUnprepareHeader(_hwo, _headers[i], HeaderSize);
                    _inUse[i] = false;
                }
            }
        }

        public void Play(byte[] pcm)
        {
            if (pcm == null || pcm.Length == 0 || _hwo == IntPtr.Zero) return;
            lock (_lock)
            {
                Reap();
                int queued = 0;
                bool any = false;
                for (int i = 0; i < SlotCount; i++) if (_inUse[i]) { queued += _ms[i]; any = true; }
                if (!any && _started)
                {
                    _started = false; // ran dry: rebuild a small cushion before resuming
                    _startBuffer.Clear();
                }
                if (queued > MaxQueuedMs) { DroppedChunks++; return; }

                if (!_started)
                {
                    _startBuffer.AddRange(pcm);
                    if (_startBuffer.Count < StartBufferMs * _bytesPerMs) return;
                    pcm = _startBuffer.ToArray();
                    _startBuffer.Clear();
                    _started = true;
                }

                for (int off = 0; off < pcm.Length; off += SlotBytes)
                {
                    int n = Math.Min(SlotBytes, pcm.Length - off);
                    int slot = -1;
                    for (int i = 0; i < SlotCount; i++) if (!_inUse[i]) { slot = i; break; }
                    if (slot < 0) { DroppedChunks++; return; }
                    Marshal.Copy(pcm, off, _data[slot], n);
                    IntPtr h = _headers[slot];
                    for (int b = 0; b < HeaderSize; b += 4) Marshal.WriteInt32(h, b, 0);
                    Marshal.WriteIntPtr(h, 0, _data[slot]);
                    Marshal.WriteInt32(h, 8, n);
                    if (waveOutPrepareHeader(_hwo, h, HeaderSize) != 0) return;
                    if (waveOutWrite(_hwo, h, HeaderSize) != 0) { waveOutUnprepareHeader(_hwo, h, HeaderSize); return; }
                    _inUse[slot] = true;
                    _ms[slot] = Math.Max(1, n / Math.Max(1, _bytesPerMs));
                }
            }
        }

        public void Dispose()
        {
            lock (_lock)
            {
                if (_hwo != IntPtr.Zero)
                {
                    waveOutReset(_hwo);
                    for (int i = 0; i < SlotCount; i++)
                        if (_inUse[i]) { waveOutUnprepareHeader(_hwo, _headers[i], HeaderSize); _inUse[i] = false; }
                    waveOutClose(_hwo);
                    _hwo = IntPtr.Zero;
                }
                for (int i = 0; i < SlotCount; i++)
                {
                    if (_headers[i] != IntPtr.Zero) { Marshal.FreeHGlobal(_headers[i]); _headers[i] = IntPtr.Zero; }
                    if (_data[i] != IntPtr.Zero) { Marshal.FreeHGlobal(_data[i]); _data[i] = IntPtr.Zero; }
                }
            }
        }
    }
}
