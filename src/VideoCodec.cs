using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

namespace SecureRdpManager
{
    /// <summary>
    /// BGRA &lt;-&gt; NV12 conversion (BT.601 limited range) for the H.264 game-mode stream. Both ends use these
    /// routines, so the colour matrix only has to agree with itself. Managed code split across cores.
    /// </summary>
    public static class YuvConverter
    {
        /// <summary>
        /// Converts (and optionally downscales) a BGRA frame into NV12. dstW/dstH must be even.
        /// dst must hold dstW * dstH * 3 / 2 bytes.
        /// </summary>
        public static void BgraToNv12(byte[] src, int srcW, int srcH, int srcStride, byte[] dst, int dstW, int dstH)
        {
            if ((dstW & 1) != 0 || (dstH & 1) != 0) throw new ArgumentException("NV12 size must be even.");
            if (dst.Length < dstW * dstH * 3 / 2) throw new ArgumentException("NV12 buffer too small.");
            bool scaled = srcW != dstW || srcH != dstH;
            int[] xMap = new int[dstW];
            for (int x = 0; x < dstW; x++)
                xMap[x] = Math.Min(srcW - 1, (int)((long)x * srcW / dstW)) * 4;
            // Box-filter 2x2 source pixels when shrinking by 1.5x or more, otherwise nearest
            bool box = scaled && (srcW >= dstW * 3 / 2 || srcH >= dstH * 3 / 2);
            int uvBase = dstW * dstH;
            int pairs = dstH / 2;

            Parallel.For(0, ChunkCount(pairs), chunk =>
            {
                int p0, p1;
                ChunkRange(pairs, chunk, out p0, out p1);
                for (int py = p0; py < p1; py++)
                {
                    int y0 = py * 2;
                    int sy0 = Math.Min(srcH - 1, (int)((long)y0 * srcH / dstH));
                    int sy1 = Math.Min(srcH - 1, (int)((long)(y0 + 1) * srcH / dstH));
                    int row0 = sy0 * srcStride;
                    int row1 = sy1 * srcStride;
                    int nrow0 = Math.Min(srcH - 1, sy0 + 1) * srcStride;
                    int nrow1 = Math.Min(srcH - 1, sy1 + 1) * srcStride;
                    int yOut0 = y0 * dstW;
                    int yOut1 = yOut0 + dstW;
                    int uvOut = uvBase + py * dstW;

                    for (int x = 0; x < dstW; x += 2)
                    {
                        int sx0 = xMap[x], sx1 = xMap[x + 1];
                        int b00, g00, r00, b01, g01, r01, b10, g10, r10, b11, g11, r11;
                        if (box)
                        {
                            Box(src, row0, nrow0, sx0, srcW, out b00, out g00, out r00);
                            Box(src, row0, nrow0, sx1, srcW, out b01, out g01, out r01);
                            Box(src, row1, nrow1, sx0, srcW, out b10, out g10, out r10);
                            Box(src, row1, nrow1, sx1, srcW, out b11, out g11, out r11);
                        }
                        else
                        {
                            int i;
                            i = row0 + sx0; b00 = src[i]; g00 = src[i + 1]; r00 = src[i + 2];
                            i = row0 + sx1; b01 = src[i]; g01 = src[i + 1]; r01 = src[i + 2];
                            i = row1 + sx0; b10 = src[i]; g10 = src[i + 1]; r10 = src[i + 2];
                            i = row1 + sx1; b11 = src[i]; g11 = src[i + 1]; r11 = src[i + 2];
                        }

                        dst[yOut0 + x] = (byte)(((66 * r00 + 129 * g00 + 25 * b00 + 128) >> 8) + 16);
                        dst[yOut0 + x + 1] = (byte)(((66 * r01 + 129 * g01 + 25 * b01 + 128) >> 8) + 16);
                        dst[yOut1 + x] = (byte)(((66 * r10 + 129 * g10 + 25 * b10 + 128) >> 8) + 16);
                        dst[yOut1 + x + 1] = (byte)(((66 * r11 + 129 * g11 + 25 * b11 + 128) >> 8) + 16);

                        int r = (r00 + r01 + r10 + r11 + 2) >> 2;
                        int g = (g00 + g01 + g10 + g11 + 2) >> 2;
                        int b = (b00 + b01 + b10 + b11 + 2) >> 2;
                        dst[uvOut + x] = (byte)(((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
                        dst[uvOut + x + 1] = (byte)(((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
                    }
                }
            });
        }

        private static void Box(byte[] src, int row, int nextRow, int sx, int srcW, out int b, out int g, out int r)
        {
            int nx = sx + 4;
            if (nx >= srcW * 4) nx = sx;
            b = (src[row + sx] + src[row + nx] + src[nextRow + sx] + src[nextRow + nx] + 2) >> 2;
            g = (src[row + sx + 1] + src[row + nx + 1] + src[nextRow + sx + 1] + src[nextRow + nx + 1] + 2) >> 2;
            r = (src[row + sx + 2] + src[row + nx + 2] + src[nextRow + sx + 2] + src[nextRow + nx + 2] + 2) >> 2;
        }

        /// <summary>
        /// Converts an NV12 picture (Y plane stride = srcStride, UV plane at uvOffset with the same stride) into
        /// BGRA (stride = width * 4). Only the top-left width x height is converted.
        /// </summary>
        public static void Nv12ToBgra(byte[] nv12, int srcStride, int uvOffset, int width, int height, byte[] dst)
        {
            if (dst.Length < width * height * 4) throw new ArgumentException("BGRA buffer too small.");
            int pairs = (height + 1) / 2;
            Parallel.For(0, ChunkCount(pairs), chunk =>
            {
                int p0, p1;
                ChunkRange(pairs, chunk, out p0, out p1);
                for (int py = p0; py < p1; py++)
                {
                    int uvRow = uvOffset + py * srcStride;
                    for (int dy = 0; dy < 2; dy++)
                    {
                        int y = py * 2 + dy;
                        if (y >= height) break;
                        int yRow = y * srcStride;
                        int o = y * width * 4;
                        for (int x = 0; x < width; x++)
                        {
                            int c = (nv12[yRow + x] - 16) * 298;
                            int uvi = uvRow + (x & ~1);
                            int d = nv12[uvi] - 128;
                            int e = nv12[uvi + 1] - 128;
                            dst[o] = Clamp((c + 516 * d + 128) >> 8);
                            dst[o + 1] = Clamp((c - 100 * d - 208 * e + 128) >> 8);
                            dst[o + 2] = Clamp((c + 409 * e + 128) >> 8);
                            dst[o + 3] = 255;
                            o += 4;
                        }
                    }
                }
            });
        }

        private static byte Clamp(int v)
        {
            return v < 0 ? (byte)0 : (v > 255 ? (byte)255 : (byte)v);
        }

        private static int ChunkCount(int rows)
        {
            return Math.Max(1, Math.Min(Environment.ProcessorCount * 2, rows / 8));
        }

        private static void ChunkRange(int rows, int chunk, out int start, out int end)
        {
            int n = ChunkCount(rows);
            start = (int)((long)rows * chunk / n);
            end = (int)((long)rows * (chunk + 1) / n);
        }

        /// <summary>Video size for a source frame: fits maxWidth (0 = native), keeps aspect, both even.</summary>
        public static void GetVideoSize(int sourceW, int sourceH, int maxWidth, out int videoW, out int videoH)
        {
            int w = sourceW, h = sourceH;
            if (maxWidth > 0 && w > maxWidth)
            {
                h = (int)Math.Round((double)h * maxWidth / w);
                w = maxWidth;
            }
            videoW = Math.Max(2, w & ~1);
            videoH = Math.Max(2, h & ~1);
        }
    }

    /// <summary>
    /// Picks the game-mode bitrate from how the connection behaves: round-trip time above the best seen
    /// (packets queueing somewhere) or sends that block mean the link is full, so the bitrate drops; a
    /// calm link lets it climb back to the quality preset's ceiling. At the floor it also halves the frame rate.
    /// </summary>
    public sealed class AdaptiveBitrate
    {
        public const int NormalIntervalMs = 16;
        public const int SlowIntervalMs = 33;
        private readonly int _max, _min;
        private int _bitrate;
        private int _interval = NormalIntervalMs;
        private long _windowStart = -1;
        private double _sendMs;
        private double _maxSendMs;
        private double _rttSum;
        private int _rttCount;
        private double _minRtt = double.MaxValue;
        private double _windowMinRtt = double.MaxValue;
        private long _minRttReset;
        private int _goodWindows;

        public AdaptiveBitrate(int maxBitrate, int minBitrate)
        {
            _max = maxBitrate;
            _min = Math.Min(minBitrate, maxBitrate);
            _bitrate = maxBitrate;
        }

        public int Bitrate { get { return _bitrate; } }
        public int FrameIntervalMs { get { return _interval; } }
        public double MinRttMs { get { return _minRtt == double.MaxValue ? 0 : _minRtt; } }

        public void OnRtt(double rttMs, long nowMs)
        {
            if (rttMs < 0) return;
            _rttSum += rttMs;
            _rttCount++;
            if (rttMs < _windowMinRtt) _windowMinRtt = rttMs;
            if (rttMs < _minRtt) _minRtt = rttMs;
            if (_minRttReset == 0) _minRttReset = nowMs;
            if (nowMs - _minRttReset > 10000 && _windowMinRtt != double.MaxValue)
            {
                // Routes change: let the baseline rise again, slowly
                _minRtt = Math.Max(_minRtt, _windowMinRtt * 0.9);
                _minRttReset = nowMs;
            }
        }

        /// <summary>Call after each frame is handed to the network. Returns true when Bitrate or FrameIntervalMs changed.</summary>
        public bool OnFrameSent(double sendMs, long nowMs)
        {
            if (_windowStart < 0) _windowStart = nowMs;
            _sendMs += sendMs;
            if (sendMs > _maxSendMs) _maxSendMs = sendMs;
            if (sendMs > 250) return Decide(nowMs, true);
            if (nowMs - _windowStart < 1000) return false;
            return Decide(nowMs, false);
        }

        private bool Decide(long nowMs, bool forceCongested)
        {
            double window = Math.Max(1, nowMs - _windowStart);
            double busy = _sendMs / window;
            double queueDelay = _rttCount > 0 && _minRtt != double.MaxValue ? _rttSum / _rttCount - _minRtt : 0;
            bool congested = forceCongested || busy > 0.35 || _maxSendMs > 120 || queueDelay > 120;
            bool calm = !congested && busy < 0.10 && queueDelay < 40;

            int oldRate = _bitrate, oldInterval = _interval;
            if (congested)
            {
                _goodWindows = 0;
                if (_bitrate <= _min) _interval = SlowIntervalMs;
                _bitrate = Math.Max(_min, (int)(_bitrate * 0.7));
            }
            else if (calm)
            {
                if (++_goodWindows >= 3)
                {
                    _goodWindows = 0;
                    if (_interval != NormalIntervalMs) _interval = NormalIntervalMs;
                    else _bitrate = Math.Min(_max, (int)(_bitrate * 1.2));
                }
            }
            else
            {
                _goodWindows = 0;
            }

            _windowStart = nowMs;
            _sendMs = 0;
            _maxSendMs = 0;
            _rttSum = 0;
            _rttCount = 0;
            _windowMinRtt = double.MaxValue;
            return _bitrate != oldRate || _interval != oldInterval;
        }
    }

    /// <summary>Annex B H.264 helpers.</summary>
    public static class H264Bitstream
    {
        /// <summary>Returns true if the access unit contains an IDR slice (NAL type 5).</summary>
        public static bool ContainsIdr(byte[] data, int offset, int length)
        {
            return ContainsNalType(data, offset, length, 5);
        }

        public static bool ContainsNalType(byte[] data, int offset, int length, int nalType)
        {
            int end = offset + length;
            for (int i = offset; i + 3 < end; i++)
            {
                if (data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1)
                {
                    if ((data[i + 3] & 0x1F) == nalType) return true;
                    i += 2;
                }
            }
            return false;
        }
    }

    /// <summary>Minimal Media Foundation interop through raw vtables (same approach as DxgiInterop).</summary>
    internal static class MfInterop
    {
        public static readonly Guid MFMediaType_Video = new Guid("73646976-0000-0010-8000-00AA00389B71");
        public static readonly Guid MFVideoFormat_H264 = new Guid("34363248-0000-0010-8000-00AA00389B71");
        public static readonly Guid MFVideoFormat_NV12 = new Guid("3231564E-0000-0010-8000-00AA00389B71");
        public static readonly Guid MF_MT_MAJOR_TYPE = new Guid("48eba18e-f8c9-4687-bf11-0a74c9f96a8f");
        public static readonly Guid MF_MT_SUBTYPE = new Guid("f7e34c9a-42e8-4714-b74b-cb29d72c35e5");
        public static readonly Guid MF_MT_FRAME_SIZE = new Guid("1652c33d-d6b2-4012-b834-72030849a37d");
        public static readonly Guid MF_MT_FRAME_RATE = new Guid("c459a2e8-3d2c-4e44-b132-fee5156c7bb0");
        public static readonly Guid MF_MT_PIXEL_ASPECT_RATIO = new Guid("c6376a1e-8d0a-4027-be45-6d9a0ad39bb6");
        public static readonly Guid MF_MT_INTERLACE_MODE = new Guid("e2724bb8-e676-4806-b4b2-a8d6efb44ccd");
        public static readonly Guid MF_MT_AVG_BITRATE = new Guid("20332624-fb0d-4d9e-bd0d-cbf6786c102e");
        public static readonly Guid MF_MT_MPEG2_PROFILE = new Guid("ad76a80b-2d5c-4e0b-b375-64e520137036");
        public static readonly Guid MF_MT_DEFAULT_STRIDE = new Guid("644b4e48-1e02-4516-b0eb-c01ca9d49ac6");
        public static readonly Guid MFMediaType_Audio = new Guid("73647561-0000-0010-8000-00AA00389B71");
        public static readonly Guid MFAudioFormat_PCM = new Guid("00000001-0000-0010-8000-00AA00389B71");
        public static readonly Guid MFAudioFormat_AAC = new Guid("00001610-0000-0010-8000-00AA00389B71");
        public static readonly Guid MF_MT_AUDIO_NUM_CHANNELS = new Guid("37e48bf5-645e-4c5b-89de-ada9e29b696a");
        public static readonly Guid MF_MT_AUDIO_SAMPLES_PER_SECOND = new Guid("5faeeae7-0290-4c31-9e8a-c534f68d9dba");
        public static readonly Guid MF_MT_AUDIO_BITS_PER_SAMPLE = new Guid("f2deb57f-40fa-4764-aa33-ed4f2d1ff669");
        public static readonly Guid MF_MT_AUDIO_BLOCK_ALIGNMENT = new Guid("322de230-9eeb-43bd-ab7a-ff412251541d");
        public static readonly Guid MF_MT_AUDIO_AVG_BYTES_PER_SECOND = new Guid("1aab75c8-cfef-451c-ab95-ac034b8e1731");
        public static readonly Guid MF_MT_AAC_PAYLOAD_TYPE = new Guid("bfbabe79-7434-4d1c-94f0-72a3b9e17188");
        public static readonly Guid MF_MT_AAC_AUDIO_PROFILE_LEVEL_INDICATION = new Guid("7632f0e6-9538-4d61-acda-ea29c8c14456");
        public static readonly Guid MF_MT_USER_DATA = new Guid("b6bc765f-4c3b-40a4-bd51-2535b66fe09d");
        public static readonly Guid CLSID_AACMFTEncoder = new Guid("93AF0C51-2275-45d2-A35B-F2BA21CAED00");
        public static readonly Guid CLSID_CMSAACDecMFT = new Guid("32d186a7-218f-4c75-8876-dd77273a8999");
        public static readonly Guid MF_LOW_LATENCY = new Guid("9c27891a-ed7a-40e1-88e8-b22727a024ee");
        public static readonly Guid MF_TRANSFORM_ASYNC = new Guid("f81a699a-649a-497d-8c73-29f8fed6ad7a");
        public static readonly Guid MF_TRANSFORM_ASYNC_UNLOCK = new Guid("e5666d6b-3422-4eb6-a421-da7db1f8e207");
        public static readonly Guid MFT_FRIENDLY_NAME_Attribute = new Guid("314ffbae-5b41-4c95-9c19-4e7d586face3");
        public static readonly Guid MFT_CATEGORY_VIDEO_ENCODER = new Guid("f79eac7d-e545-4387-bdee-d647d7bde42a");
        public static readonly Guid CLSID_MSH264EncoderMFT = new Guid("6ca50344-051a-4ded-9779-a43305165e35");
        public static readonly Guid CLSID_MSH264DecoderMFT = new Guid("62CE7E72-4C71-4d20-B15D-452831A87D9D");
        public static readonly Guid IID_IMFTransform = new Guid("bf94c121-5b05-4e6f-8000-ba598961414d");
        public static readonly Guid IID_ICodecAPI = new Guid("901db4c7-31ce-41a2-85dc-8fa0bf41b8da");
        public static readonly Guid IID_IMFMediaEventGenerator = new Guid("2CD0BD52-BCD5-4B89-B62C-EADC0C031E7D");
        public static readonly Guid IID_IMFShutdown = new Guid("97ec2ea4-0e42-4937-97ac-9d6d328824e1");
        public static readonly Guid CODECAPI_AVLowLatencyMode = new Guid("9c27891a-ed7a-40e1-88e8-b22727a024ee");
        public static readonly Guid CODECAPI_AVEncCommonRateControlMode = new Guid("1c0608e9-370c-4710-8a58-cb6181c42423");
        public static readonly Guid CODECAPI_AVEncCommonMeanBitRate = new Guid("f7222374-2144-4815-b550-a37f8e12ee52");
        public static readonly Guid CODECAPI_AVEncMPVGOPSize = new Guid("95f31b26-95a4-41aa-9303-246a7fc6eef1");
        public static readonly Guid CODECAPI_AVEncVideoForceKeyFrame = new Guid("398c1b98-8353-475a-9ef2-8f265d260345");
        public static readonly Guid CODECAPI_AVEncMPVDefaultBPictureCount = new Guid("8d390aac-dc5c-4200-b57f-814d04babab2");
        public static readonly Guid CODECAPI_AVEncCommonQualityVsSpeed = new Guid("98332df8-03cd-476b-89fa-3f9e442dec9f");

        public const int S_OK = 0;
        public const int E_NOTIMPL = unchecked((int)0x80004001);
        public const int MF_E_TRANSFORM_NEED_MORE_INPUT = unchecked((int)0xC00D6D72);
        public const int MF_E_TRANSFORM_STREAM_CHANGE = unchecked((int)0xC00D6D61);
        public const int MF_E_NOTACCEPTING = unchecked((int)0xC00D36B5);
        public const int MF_E_NO_EVENTS_AVAILABLE = unchecked((int)0xC00D3E80);
        public const int MF_E_NO_MORE_TYPES = unchecked((int)0xC00D36B9);

        public const uint MFT_MESSAGE_COMMAND_FLUSH = 0;
        public const uint MFT_MESSAGE_NOTIFY_BEGIN_STREAMING = 0x10000000;
        public const uint MFT_MESSAGE_NOTIFY_END_STREAMING = 0x10000001;
        public const uint MFT_MESSAGE_NOTIFY_START_OF_STREAM = 0x10000003;
        public const uint MFT_OUTPUT_STREAM_PROVIDES_SAMPLES = 0x100;
        public const uint MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES = 0x200;
        public const uint MFT_ENUM_FLAG_HARDWARE = 0x4;
        public const uint MFT_ENUM_FLAG_SORTANDFILTER = 0x40;
        public const uint MF_EVENT_FLAG_NO_WAIT = 1;
        public const uint METransformNeedInput = 601;
        public const uint METransformHaveOutput = 602;
        public const uint MFVideoInterlace_Progressive = 2;
        public const uint eAVEncH264VProfile_Base = 66;
        public const uint eAVEncCommonRateControlMode_CBR = 0;

        // IMFAttributes (also the base of IMFMediaType, IMFSample, IMFActivate, IMFMediaEvent)
        private const int Attr_GetUINT32 = 7, Attr_GetUINT64 = 8, Attr_GetAllocatedString = 13;
        private const int Attr_SetUINT32 = 21, Attr_SetUINT64 = 22, Attr_SetGUID = 24, Attr_SetBlob = 26, Attr_GetGUID = 10;
        private const int Sample_SetSampleTime = 36, Sample_SetSampleDuration = 38, Sample_ConvertToContiguousBuffer = 41, Sample_AddBuffer = 42;
        private const int Buffer_Lock = 3, Buffer_Unlock = 4, Buffer_SetCurrentLength = 6;
        private const int Mft_GetStreamIDs = 5, Mft_GetOutputStreamInfo = 7, Mft_GetAttributes = 8, Mft_GetOutputAvailableType = 14,
            Mft_SetInputType = 15, Mft_SetOutputType = 16, Mft_GetOutputCurrentType = 18, Mft_ProcessMessage = 23,
            Mft_ProcessInput = 24, Mft_ProcessOutput = 25;
        private const int CodecApi_SetValue = 9;
        private const int Activate_ActivateObject = 33;
        private const int EventGen_GetEvent = 3;
        private const int Event_GetType = 33;
        private const int Shutdown_Shutdown = 3;

        [StructLayout(LayoutKind.Sequential)]
        public struct MFT_OUTPUT_STREAM_INFO
        {
            public uint dwFlags;
            public uint cbSize;
            public uint cbAlignment;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct MFT_OUTPUT_DATA_BUFFER
        {
            public uint dwStreamID;
            public IntPtr pSample;
            public uint dwStatus;
            public IntPtr pEvents;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct MFT_REGISTER_TYPE_INFO
        {
            public Guid guidMajorType;
            public Guid guidSubtype;
        }

        /// <summary>VARIANT large enough for x64 (24 bytes); only VT_UI4 and VT_BOOL are used.</summary>
        [StructLayout(LayoutKind.Explicit, Size = 24)]
        public struct VARIANT
        {
            [FieldOffset(0)] public ushort vt;
            [FieldOffset(8)] public uint ulVal;
            [FieldOffset(8)] public short boolVal;
        }

        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetUInt32Fn(IntPtr self, ref Guid key, out uint value);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetUInt64Fn(IntPtr self, ref Guid key, out ulong value);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetAllocatedStringFn(IntPtr self, ref Guid key, out IntPtr str, out uint length);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int SetUInt32Fn(IntPtr self, ref Guid key, uint value);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int SetUInt64Fn(IntPtr self, ref Guid key, ulong value);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int SetGuidFn(IntPtr self, ref Guid key, ref Guid value);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int SetBlobFn(IntPtr self, ref Guid key, [In] byte[] data, uint size);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetGuidAttrFn(IntPtr self, ref Guid key, out Guid value);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int SetInt64Fn(IntPtr self, long value);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int OutPtrFn(IntPtr self, out IntPtr value);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int InPtrFn(IntPtr self, IntPtr value);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int LockFn(IntPtr self, out IntPtr data, out uint maxLength, out uint currentLength);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int NoArgFn(IntPtr self);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int SetUIntFn(IntPtr self, uint value);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetStreamIdsFn(IntPtr self, uint inSize, [Out] uint[] inIds, uint outSize, [Out] uint[] outIds);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetOutputStreamInfoFn(IntPtr self, uint streamId, out MFT_OUTPUT_STREAM_INFO info);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetAvailableTypeFn(IntPtr self, uint streamId, uint index, out IntPtr type);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int SetTypeFn(IntPtr self, uint streamId, IntPtr type, uint flags);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetCurrentTypeFn(IntPtr self, uint streamId, out IntPtr type);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int ProcessMessageFn(IntPtr self, uint message, IntPtr param);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int ProcessInputFn(IntPtr self, uint streamId, IntPtr sample, uint flags);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int ProcessOutputFn(IntPtr self, uint flags, uint count, [In, Out] MFT_OUTPUT_DATA_BUFFER[] buffers, out uint status);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int CodecSetValueFn(IntPtr self, ref Guid api, ref VARIANT value);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int ActivateObjectFn(IntPtr self, ref Guid riid, out IntPtr obj);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetEventFn(IntPtr self, uint flags, out IntPtr ev);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int GetEventTypeFn(IntPtr self, out uint type);

        [DllImport("mfplat.dll", ExactSpelling = true)]
        private static extern int MFStartup(uint version, uint flags);
        [DllImport("mfplat.dll", ExactSpelling = true)]
        public static extern int MFCreateMediaType(out IntPtr mediaType);
        [DllImport("mfplat.dll", ExactSpelling = true)]
        public static extern int MFCreateSample(out IntPtr sample);
        [DllImport("mfplat.dll", ExactSpelling = true)]
        public static extern int MFCreateMemoryBuffer(uint maxLength, out IntPtr buffer);
        [DllImport("mfplat.dll", ExactSpelling = true)]
        public static extern int MFTEnumEx(Guid category, uint flags, ref MFT_REGISTER_TYPE_INFO inputType, ref MFT_REGISTER_TYPE_INFO outputType,
            out IntPtr activates, out uint count);
        [DllImport("ole32.dll", ExactSpelling = true)]
        public static extern int CoCreateInstance(ref Guid clsid, IntPtr outer, uint context, ref Guid iid, out IntPtr obj);
        [DllImport("ole32.dll", ExactSpelling = true)]
        public static extern int CoInitializeEx(IntPtr reserved, uint coInit);
        [DllImport("ole32.dll", ExactSpelling = true)]
        public static extern void CoTaskMemFree(IntPtr p);

        private static readonly object StartupLock = new object();
        private static int _startupResult = 1; // 1 = not tried yet

        /// <summary>Initialises COM (MTA) on the calling thread and Media Foundation once per process.</summary>
        public static void EnsureStarted()
        {
            CoInitializeEx(IntPtr.Zero, 0); // COINIT_MULTITHREADED; S_FALSE / RPC_E_CHANGED_MODE are fine
            lock (StartupLock)
            {
                if (_startupResult == 1)
                {
                    try { _startupResult = MFStartup(0x00020070, 0); } // MF_VERSION, MFSTARTUP_FULL
                    catch (Exception) { _startupResult = unchecked((int)0x80004005); }
                }
                if (_startupResult < 0) throw new InvalidOperationException("Media Foundation is not available on this PC (0x" + _startupResult.ToString("X8") + ").");
            }
        }

        private static T Method<T>(IntPtr comObject, int slot) where T : class
        {
            IntPtr vtable = Marshal.ReadIntPtr(comObject);
            IntPtr fn = Marshal.ReadIntPtr(vtable, slot * IntPtr.Size);
            return Marshal.GetDelegateForFunctionPointer(fn, typeof(T)) as T;
        }

        public static void Release(ref IntPtr p)
        {
            if (p != IntPtr.Zero)
            {
                Marshal.Release(p);
                p = IntPtr.Zero;
            }
        }

        public static void Check(int hr, string what)
        {
            if (hr < 0) throw new InvalidOperationException(what + " failed (0x" + hr.ToString("X8") + ").");
        }

        // ---- IMFAttributes ----
        public static int SetUInt32(IntPtr attrs, Guid key, uint value) { return Method<SetUInt32Fn>(attrs, Attr_SetUINT32)(attrs, ref key, value); }
        public static int SetUInt64(IntPtr attrs, Guid key, ulong value) { return Method<SetUInt64Fn>(attrs, Attr_SetUINT64)(attrs, ref key, value); }
        public static int SetGuid(IntPtr attrs, Guid key, Guid value) { return Method<SetGuidFn>(attrs, Attr_SetGUID)(attrs, ref key, ref value); }
        public static int SetBlob(IntPtr attrs, Guid key, byte[] data) { return Method<SetBlobFn>(attrs, Attr_SetBlob)(attrs, ref key, data, (uint)data.Length); }

        public static Guid GetGuidOrEmpty(IntPtr attrs, Guid key)
        {
            Guid v;
            return Method<GetGuidAttrFn>(attrs, Attr_GetGUID)(attrs, ref key, out v) >= 0 ? v : Guid.Empty;
        }

        public static int SetPair(IntPtr attrs, Guid key, uint hi, uint lo) { return SetUInt64(attrs, key, ((ulong)hi << 32) | lo); }

        public static bool TryGetUInt32(IntPtr attrs, Guid key, out uint value)
        {
            return Method<GetUInt32Fn>(attrs, Attr_GetUINT32)(attrs, ref key, out value) >= 0;
        }

        public static bool TryGetUInt64(IntPtr attrs, Guid key, out ulong value)
        {
            return Method<GetUInt64Fn>(attrs, Attr_GetUINT64)(attrs, ref key, out value) >= 0;
        }

        public static string GetString(IntPtr attrs, Guid key)
        {
            IntPtr str;
            uint len;
            if (Method<GetAllocatedStringFn>(attrs, Attr_GetAllocatedString)(attrs, ref key, out str, out len) < 0 || str == IntPtr.Zero) return null;
            try { return Marshal.PtrToStringUni(str, (int)len); }
            finally { CoTaskMemFree(str); }
        }

        // ---- IMFSample / IMFMediaBuffer ----
        public static int SetSampleTime(IntPtr sample, long t) { return Method<SetInt64Fn>(sample, Sample_SetSampleTime)(sample, t); }
        public static int SetSampleDuration(IntPtr sample, long d) { return Method<SetInt64Fn>(sample, Sample_SetSampleDuration)(sample, d); }
        public static int AddBuffer(IntPtr sample, IntPtr buffer) { return Method<InPtrFn>(sample, Sample_AddBuffer)(sample, buffer); }
        public static int ConvertToContiguousBuffer(IntPtr sample, out IntPtr buffer) { return Method<OutPtrFn>(sample, Sample_ConvertToContiguousBuffer)(sample, out buffer); }
        public static int Lock(IntPtr buffer, out IntPtr data, out uint max, out uint cur) { return Method<LockFn>(buffer, Buffer_Lock)(buffer, out data, out max, out cur); }
        public static int Unlock(IntPtr buffer) { return Method<NoArgFn>(buffer, Buffer_Unlock)(buffer); }
        public static int SetCurrentLength(IntPtr buffer, uint len) { return Method<SetUIntFn>(buffer, Buffer_SetCurrentLength)(buffer, len); }

        /// <summary>Copies bytes into a new single-buffer sample.</summary>
        public static IntPtr CreateSample(byte[] data, int offset, int length, long time, long duration)
        {
            IntPtr sample = IntPtr.Zero, buffer = IntPtr.Zero;
            try
            {
                Check(MFCreateSample(out sample), "MFCreateSample");
                Check(MFCreateMemoryBuffer((uint)Math.Max(1, length), out buffer), "MFCreateMemoryBuffer");
                IntPtr p; uint max, cur;
                Check(Lock(buffer, out p, out max, out cur), "IMFMediaBuffer.Lock");
                try { Marshal.Copy(data, offset, p, length); }
                finally { Unlock(buffer); }
                Check(SetCurrentLength(buffer, (uint)length), "SetCurrentLength");
                Check(AddBuffer(sample, buffer), "AddBuffer");
                SetSampleTime(sample, time);
                SetSampleDuration(sample, duration);
                IntPtr result = sample;
                sample = IntPtr.Zero;
                return result;
            }
            finally
            {
                Release(ref buffer);
                Release(ref sample);
            }
        }

        /// <summary>Allocates an empty sample with one buffer of the given size (for MFTs that don't provide samples).</summary>
        public static IntPtr CreateEmptySample(int size)
        {
            IntPtr sample = IntPtr.Zero, buffer = IntPtr.Zero;
            try
            {
                Check(MFCreateSample(out sample), "MFCreateSample");
                Check(MFCreateMemoryBuffer((uint)Math.Max(1, size), out buffer), "MFCreateMemoryBuffer");
                Check(AddBuffer(sample, buffer), "AddBuffer");
                IntPtr result = sample;
                sample = IntPtr.Zero;
                return result;
            }
            finally
            {
                Release(ref buffer);
                Release(ref sample);
            }
        }

        /// <summary>Copies a sample's bytes into dst (grown when needed). Returns the length.</summary>
        public static int CopySample(IntPtr sample, ref byte[] dst)
        {
            IntPtr buffer;
            Check(ConvertToContiguousBuffer(sample, out buffer), "ConvertToContiguousBuffer");
            try
            {
                IntPtr p; uint max, cur;
                Check(Lock(buffer, out p, out max, out cur), "IMFMediaBuffer.Lock");
                try
                {
                    int n = (int)cur;
                    if (dst == null || dst.Length < n) dst = new byte[n];
                    if (n > 0) Marshal.Copy(p, dst, 0, n);
                    return n;
                }
                finally { Unlock(buffer); }
            }
            finally { Release(ref buffer); }
        }

        public static void ResetSampleLength(IntPtr sample)
        {
            IntPtr buffer;
            if (ConvertToContiguousBuffer(sample, out buffer) < 0) return;
            SetCurrentLength(buffer, 0);
            Release(ref buffer);
        }

        // ---- IMFTransform ----
        public static uint[] GetStreamIds(IntPtr mft)
        {
            uint[] inIds = new uint[1], outIds = new uint[1];
            int hr = Method<GetStreamIdsFn>(mft, Mft_GetStreamIDs)(mft, 1, inIds, 1, outIds);
            if (hr < 0) return new uint[] { 0, 0 };
            return new uint[] { inIds[0], outIds[0] };
        }

        public static MFT_OUTPUT_STREAM_INFO GetOutputStreamInfo(IntPtr mft, uint id)
        {
            MFT_OUTPUT_STREAM_INFO info;
            Check(Method<GetOutputStreamInfoFn>(mft, Mft_GetOutputStreamInfo)(mft, id, out info), "GetOutputStreamInfo");
            return info;
        }

        public static IntPtr GetAttributes(IntPtr mft)
        {
            IntPtr a;
            return Method<OutPtrFn>(mft, Mft_GetAttributes)(mft, out a) >= 0 ? a : IntPtr.Zero;
        }

        public static int GetOutputAvailableType(IntPtr mft, uint id, uint index, out IntPtr type) { return Method<GetAvailableTypeFn>(mft, Mft_GetOutputAvailableType)(mft, id, index, out type); }
        public static int SetInputType(IntPtr mft, uint id, IntPtr type) { return Method<SetTypeFn>(mft, Mft_SetInputType)(mft, id, type, 0); }
        public static int SetOutputType(IntPtr mft, uint id, IntPtr type) { return Method<SetTypeFn>(mft, Mft_SetOutputType)(mft, id, type, 0); }
        public static int GetOutputCurrentType(IntPtr mft, uint id, out IntPtr type) { return Method<GetCurrentTypeFn>(mft, Mft_GetOutputCurrentType)(mft, id, out type); }
        public static int ProcessMessage(IntPtr mft, uint msg) { return Method<ProcessMessageFn>(mft, Mft_ProcessMessage)(mft, msg, IntPtr.Zero); }
        public static int ProcessInput(IntPtr mft, uint id, IntPtr sample) { return Method<ProcessInputFn>(mft, Mft_ProcessInput)(mft, id, sample, 0); }

        public static int ProcessOutput(IntPtr mft, MFT_OUTPUT_DATA_BUFFER[] buffers, out uint status)
        {
            return Method<ProcessOutputFn>(mft, Mft_ProcessOutput)(mft, 0, (uint)buffers.Length, buffers, out status);
        }

        // ---- ICodecAPI ----
        public static int SetCodecUInt32(IntPtr codecApi, Guid api, uint value)
        {
            if (codecApi == IntPtr.Zero) return E_NOTIMPL;
            var v = new VARIANT { vt = 19, ulVal = value }; // VT_UI4
            return Method<CodecSetValueFn>(codecApi, CodecApi_SetValue)(codecApi, ref api, ref v);
        }

        public static int SetCodecBool(IntPtr codecApi, Guid api, bool value)
        {
            if (codecApi == IntPtr.Zero) return E_NOTIMPL;
            var v = new VARIANT { vt = 11, boolVal = (short)(value ? -1 : 0) }; // VT_BOOL
            return Method<CodecSetValueFn>(codecApi, CodecApi_SetValue)(codecApi, ref api, ref v);
        }

        // ---- IMFActivate / events / shutdown ----
        public static int ActivateObject(IntPtr activate, Guid iid, out IntPtr obj) { return Method<ActivateObjectFn>(activate, Activate_ActivateObject)(activate, ref iid, out obj); }
        public static int GetEvent(IntPtr generator, uint flags, out IntPtr ev) { return Method<GetEventFn>(generator, EventGen_GetEvent)(generator, flags, out ev); }

        public static uint GetEventType(IntPtr ev)
        {
            uint t;
            return Method<GetEventTypeFn>(ev, Event_GetType)(ev, out t) >= 0 ? t : 0;
        }

        public static void Shutdown(IntPtr shutdown) { Method<NoArgFn>(shutdown, Shutdown_Shutdown)(shutdown); }

        public static IntPtr QueryInterface(IntPtr obj, Guid iid)
        {
            IntPtr result;
            return Marshal.QueryInterface(obj, ref iid, out result) >= 0 ? result : IntPtr.Zero;
        }

        public static IntPtr CreateVideoType(Guid subtype, int width, int height, int fps)
        {
            IntPtr t;
            Check(MFCreateMediaType(out t), "MFCreateMediaType");
            SetGuid(t, MF_MT_MAJOR_TYPE, MFMediaType_Video);
            SetGuid(t, MF_MT_SUBTYPE, subtype);
            if (width > 0 && height > 0) SetPair(t, MF_MT_FRAME_SIZE, (uint)width, (uint)height);
            if (fps > 0) SetPair(t, MF_MT_FRAME_RATE, (uint)fps, 1);
            SetPair(t, MF_MT_PIXEL_ASPECT_RATIO, 1, 1);
            SetUInt32(t, MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
            return t;
        }
    }

    /// <summary>
    /// Shared plumbing for a Media Foundation transform driven synchronously, including async (hardware)
    /// MFTs, whose NeedInput/HaveOutput events are polled.
    /// </summary>
    public abstract class MfTransformBase : IDisposable
    {
        protected IntPtr Mft;
        protected IntPtr Events;      // IMFMediaEventGenerator for async MFTs
        protected uint InId, OutId;
        protected bool IsAsync;
        protected bool ProvidesSamples;
        protected int OutputBufferSize;
        private IntPtr _outSample;
        private int _needInput;
        private int _haveOutput;
        private byte[] _scratch;

        protected void InitStreams()
        {
            uint[] ids = MfInterop.GetStreamIds(Mft);
            InId = ids[0];
            OutId = ids[1];
        }

        protected void RefreshOutputInfo()
        {
            MfInterop.MFT_OUTPUT_STREAM_INFO info = MfInterop.GetOutputStreamInfo(Mft, OutId);
            ProvidesSamples = (info.dwFlags & (MfInterop.MFT_OUTPUT_STREAM_PROVIDES_SAMPLES | MfInterop.MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES)) != 0;
            int size = (int)info.cbSize;
            if (!ProvidesSamples && (size > OutputBufferSize || _outSample == IntPtr.Zero))
            {
                MfInterop.Release(ref _outSample);
                OutputBufferSize = Math.Max(size, OutputBufferSize);
                _outSample = MfInterop.CreateEmptySample(Math.Max(OutputBufferSize, 4096));
            }
        }

        protected void BeginStreaming()
        {
            MfInterop.ProcessMessage(Mft, MfInterop.MFT_MESSAGE_NOTIFY_BEGIN_STREAMING);
            MfInterop.ProcessMessage(Mft, MfInterop.MFT_MESSAGE_NOTIFY_START_OF_STREAM);
        }

        /// <summary>Called when ProcessOutput reports a format change; must set a new output type.</summary>
        protected abstract void OnStreamChange();

        /// <summary>
        /// Feeds one sample and collects whatever output is ready. Each output sample's bytes are passed to
        /// onOutput(buffer, length). Returns false if the MFT did not take the input in time (frame dropped).
        /// </summary>
        protected bool Process(IntPtr inputSample, Action<byte[], int> onOutput, int waitOutputMs)
        {
            if (!IsAsync)
            {
                int hr = MfInterop.ProcessInput(Mft, InId, inputSample);
                if (hr == MfInterop.MF_E_NOTACCEPTING)
                {
                    DrainSync(onOutput);
                    hr = MfInterop.ProcessInput(Mft, InId, inputSample);
                }
                MfInterop.Check(hr, "ProcessInput");
                DrainSync(onOutput);
                return true;
            }

            // Async MFT: wait for an input slot, feed, then wait briefly for the encoded frame
            var sw = Stopwatch.StartNew();
            while (_needInput == 0)
            {
                PumpEvents(onOutput);
                if (_needInput > 0) break;
                if (sw.ElapsedMilliseconds > 250) return false;
                Thread.Sleep(1);
            }
            MfInterop.Check(MfInterop.ProcessInput(Mft, InId, inputSample), "ProcessInput");
            _needInput--;

            sw.Restart();
            int got = 0;
            while (sw.ElapsedMilliseconds < waitOutputMs)
            {
                got += PumpEvents(onOutput);
                if (got > 0) break; // the next call waits for its own input slot
                Thread.Sleep(1);
            }
            return true;
        }

        private int PumpEvents(Action<byte[], int> onOutput)
        {
            int outputs = 0;
            while (true)
            {
                IntPtr ev;
                int hr = MfInterop.GetEvent(Events, MfInterop.MF_EVENT_FLAG_NO_WAIT, out ev);
                if (hr < 0 || ev == IntPtr.Zero) break;
                uint type = MfInterop.GetEventType(ev);
                MfInterop.Release(ref ev);
                if (type == MfInterop.METransformNeedInput) _needInput++;
                else if (type == MfInterop.METransformHaveOutput) _haveOutput++;
            }
            while (_haveOutput > 0)
            {
                _haveOutput--;
                if (TakeOutput(onOutput) == 1) outputs++;
            }
            return outputs;
        }

        private void DrainSync(Action<byte[], int> onOutput)
        {
            for (int guard = 0; guard < 16; guard++)
            {
                int r = TakeOutput(onOutput);
                if (r <= 0) return;
            }
        }

        /// <summary>1 = got output, 0 = needs more input, -1 = stream change handled.</summary>
        private int TakeOutput(Action<byte[], int> onOutput)
        {
            var buffers = new MfInterop.MFT_OUTPUT_DATA_BUFFER[1];
            buffers[0].dwStreamID = OutId;
            if (!ProvidesSamples)
            {
                MfInterop.ResetSampleLength(_outSample);
                buffers[0].pSample = _outSample;
            }
            uint status;
            int hr = MfInterop.ProcessOutput(Mft, buffers, out status);
            if (buffers[0].pEvents != IntPtr.Zero) MfInterop.Release(ref buffers[0].pEvents);

            if (hr == MfInterop.MF_E_TRANSFORM_NEED_MORE_INPUT) return 0;
            if (hr == MfInterop.MF_E_TRANSFORM_STREAM_CHANGE)
            {
                if (ProvidesSamples && buffers[0].pSample != IntPtr.Zero) MfInterop.Release(ref buffers[0].pSample);
                OnStreamChange();
                RefreshOutputInfo();
                return -1;
            }
            MfInterop.Check(hr, "ProcessOutput");

            IntPtr sample = buffers[0].pSample;
            try
            {
                if (sample != IntPtr.Zero)
                {
                    int n = MfInterop.CopySample(sample, ref _scratch);
                    if (n > 0) onOutput(_scratch, n);
                }
            }
            finally
            {
                if (ProvidesSamples && sample != IntPtr.Zero) MfInterop.Release(ref sample);
            }
            return 1;
        }

        private bool _timerRaised;

        [DllImport("winmm.dll", EntryPoint = "timeBeginPeriod")]
        private static extern uint TimeBeginPeriod(uint ms);

        [DllImport("winmm.dll", EntryPoint = "timeEndPeriod")]
        private static extern uint TimeEndPeriod(uint ms);

        /// <summary>Async MFTs are polled with 1 ms sleeps; the default 15.6 ms timer would cap them near 30 fps.</summary>
        protected void RaiseTimerResolution()
        {
            if (_timerRaised) return;
            try { _timerRaised = TimeBeginPeriod(1) == 0; } catch { _timerRaised = false; }
        }

        public virtual void Dispose()
        {
            if (_timerRaised) { try { TimeEndPeriod(1); } catch { } _timerRaised = false; }
            if (Mft != IntPtr.Zero)
            {
                try { MfInterop.ProcessMessage(Mft, MfInterop.MFT_MESSAGE_NOTIFY_END_STREAMING); } catch { }
                IntPtr shutdown = MfInterop.QueryInterface(Mft, MfInterop.IID_IMFShutdown);
                if (shutdown != IntPtr.Zero)
                {
                    try { MfInterop.Shutdown(shutdown); } catch { }
                    MfInterop.Release(ref shutdown);
                }
            }
            MfInterop.Release(ref _outSample);
            MfInterop.Release(ref Events);
            MfInterop.Release(ref Mft);
        }
    }

    /// <summary>
    /// H.264 encoder (Media Foundation): prefers the graphics card's encoder, falls back to the Microsoft
    /// software encoder. Baseline profile, CBR, low-latency mode, no B-frames, keyframes on request.
    /// </summary>
    public sealed class H264Encoder : MfTransformBase
    {
        private IntPtr _codecApi;
        private int _width, _height, _fps, _bitrate;
        private long _frameIndex;
        private bool _forceKeyframeFailed;

        public string Name { get; private set; }
        public bool IsHardware { get; private set; }
        public int Width { get { return _width; } }
        public int Height { get { return _height; } }
        public int Bitrate { get { return _bitrate; } }

        private H264Encoder() { }

        private static int _available = -1;

        /// <summary>True if this PC has any H.264 encoder MFT (cached after the first call).</summary>
        public static bool IsAvailable()
        {
            if (_available >= 0) return _available == 1;
            bool ok = false;
            try
            {
                MfInterop.EnsureStarted();
                Guid clsid = MfInterop.CLSID_MSH264EncoderMFT, iid = MfInterop.IID_IMFTransform;
                IntPtr mft;
                if (MfInterop.CoCreateInstance(ref clsid, IntPtr.Zero, 1, ref iid, out mft) >= 0 && mft != IntPtr.Zero)
                {
                    ok = true;
                    MfInterop.Release(ref mft);
                }
                else
                {
                    ok = CountHardwareEncoders() > 0;
                }
            }
            catch { ok = false; }
            _available = ok ? 1 : 0;
            return ok;
        }

        private static int CountHardwareEncoders()
        {
            List<IntPtr> acts = EnumHardware();
            int n = acts.Count;
            for (int i = 0; i < acts.Count; i++) { IntPtr a = acts[i]; MfInterop.Release(ref a); }
            return n;
        }

        private static List<IntPtr> EnumHardware()
        {
            var list = new List<IntPtr>();
            var input = new MfInterop.MFT_REGISTER_TYPE_INFO { guidMajorType = MfInterop.MFMediaType_Video, guidSubtype = MfInterop.MFVideoFormat_NV12 };
            var output = new MfInterop.MFT_REGISTER_TYPE_INFO { guidMajorType = MfInterop.MFMediaType_Video, guidSubtype = MfInterop.MFVideoFormat_H264 };
            IntPtr array;
            uint count;
            if (MfInterop.MFTEnumEx(MfInterop.MFT_CATEGORY_VIDEO_ENCODER, MfInterop.MFT_ENUM_FLAG_HARDWARE | MfInterop.MFT_ENUM_FLAG_SORTANDFILTER,
                ref input, ref output, out array, out count) < 0 || array == IntPtr.Zero)
                return list;
            for (int i = 0; i < count; i++) list.Add(Marshal.ReadIntPtr(array, i * IntPtr.Size));
            MfInterop.CoTaskMemFree(array);
            return list;
        }

        /// <summary>
        /// Creates an encoder for width x height NV12 frames (even sizes). Tries hardware encoders first unless
        /// allowHardware is false. Returns null with a reason when nothing works.
        /// </summary>
        public static H264Encoder TryCreate(int width, int height, int fps, int bitrate, bool allowHardware, out string error)
        {
            error = null;
            var errors = new List<string>();
            try { MfInterop.EnsureStarted(); }
            catch (Exception ex) { error = ex.Message; return null; }

            if (allowHardware)
            {
                List<IntPtr> acts = EnumHardware();
                try
                {
                    for (int i = 0; i < acts.Count; i++)
                    {
                        string name = MfInterop.GetString(acts[i], MfInterop.MFT_FRIENDLY_NAME_Attribute) ?? "Hardware H.264 encoder";
                        IntPtr mft;
                        if (MfInterop.ActivateObject(acts[i], MfInterop.IID_IMFTransform, out mft) < 0 || mft == IntPtr.Zero)
                        {
                            errors.Add(name + ": activate failed");
                            continue;
                        }
                        var enc = new H264Encoder { Mft = mft, Name = name, IsHardware = true };
                        try
                        {
                            enc.Configure(width, height, fps, bitrate);
                            if (enc.SelfTest()) return enc;
                            errors.Add(name + ": produced no output");
                        }
                        catch (Exception ex) { errors.Add(name + ": " + ex.Message); }
                        enc.Dispose();
                    }
                }
                finally
                {
                    for (int i = 0; i < acts.Count; i++) { IntPtr a = acts[i]; MfInterop.Release(ref a); }
                }
            }

            try
            {
                Guid clsid = MfInterop.CLSID_MSH264EncoderMFT, iid = MfInterop.IID_IMFTransform;
                IntPtr mft;
                MfInterop.Check(MfInterop.CoCreateInstance(ref clsid, IntPtr.Zero, 1, ref iid, out mft), "Create Microsoft H.264 encoder");
                var enc = new H264Encoder { Mft = mft, Name = "Microsoft H.264 (software)", IsHardware = false };
                try
                {
                    enc.Configure(width, height, fps, bitrate);
                    return enc;
                }
                catch
                {
                    enc.Dispose();
                    throw;
                }
            }
            catch (Exception ex) { errors.Add("Software encoder: " + ex.Message); }

            error = string.Join("; ", errors.ToArray());
            return null;
        }

        private void Configure(int width, int height, int fps, int bitrate)
        {
            _width = width; _height = height; _fps = fps; _bitrate = bitrate;

            IntPtr attrs = MfInterop.GetAttributes(Mft);
            if (attrs != IntPtr.Zero)
            {
                uint isAsync;
                if (MfInterop.TryGetUInt32(attrs, MfInterop.MF_TRANSFORM_ASYNC, out isAsync) && isAsync != 0)
                {
                    MfInterop.Check(MfInterop.SetUInt32(attrs, MfInterop.MF_TRANSFORM_ASYNC_UNLOCK, 1), "Unlock async MFT");
                    IsAsync = true;
                }
                MfInterop.SetUInt32(attrs, MfInterop.MF_LOW_LATENCY, 1);
                MfInterop.Release(ref attrs);
            }
            if (IsAsync)
            {
                RaiseTimerResolution();
                Events = MfInterop.QueryInterface(Mft, MfInterop.IID_IMFMediaEventGenerator);
                if (Events == IntPtr.Zero) throw new InvalidOperationException("Async encoder has no event generator.");
            }
            InitStreams();

            _codecApi = MfInterop.QueryInterface(Mft, MfInterop.IID_ICodecAPI);
            // Best effort: not every encoder supports every knob
            MfInterop.SetCodecBool(_codecApi, MfInterop.CODECAPI_AVLowLatencyMode, true);
            MfInterop.SetCodecUInt32(_codecApi, MfInterop.CODECAPI_AVEncCommonRateControlMode, MfInterop.eAVEncCommonRateControlMode_CBR);
            MfInterop.SetCodecUInt32(_codecApi, MfInterop.CODECAPI_AVEncCommonMeanBitRate, (uint)bitrate);
            MfInterop.SetCodecUInt32(_codecApi, MfInterop.CODECAPI_AVEncMPVGOPSize, (uint)(fps * 10));
            MfInterop.SetCodecUInt32(_codecApi, MfInterop.CODECAPI_AVEncMPVDefaultBPictureCount, 0);
            MfInterop.SetCodecUInt32(_codecApi, MfInterop.CODECAPI_AVEncCommonQualityVsSpeed, 33);

            // Encoders want the output (H.264) type before the input type
            IntPtr outType = MfInterop.CreateVideoType(MfInterop.MFVideoFormat_H264, width, height, fps);
            try
            {
                MfInterop.SetUInt32(outType, MfInterop.MF_MT_AVG_BITRATE, (uint)bitrate);
                MfInterop.SetUInt32(outType, MfInterop.MF_MT_MPEG2_PROFILE, MfInterop.eAVEncH264VProfile_Base);
                MfInterop.Check(MfInterop.SetOutputType(Mft, OutId, outType), "Set H.264 output type");
            }
            finally { MfInterop.Release(ref outType); }

            IntPtr inType = MfInterop.CreateVideoType(MfInterop.MFVideoFormat_NV12, width, height, fps);
            try
            {
                MfInterop.SetUInt32(inType, MfInterop.MF_MT_DEFAULT_STRIDE, (uint)width);
                MfInterop.Check(MfInterop.SetInputType(Mft, InId, inType), "Set NV12 input type");
            }
            finally { MfInterop.Release(ref inType); }

            RefreshOutputInfo();
            if (!ProvidesSamples && OutputBufferSize < width * height)
            {
                OutputBufferSize = width * height; // generous: a keyframe never exceeds 1 byte per pixel at our bitrates
                RefreshOutputInfo();
            }
            BeginStreaming();
        }

        /// <summary>Hardware encoders sometimes accept the setup and then fail on the first frame; check one frame.</summary>
        private bool SelfTest()
        {
            byte[] gray = new byte[_width * _height * 3 / 2];
            for (int i = 0; i < gray.Length; i++) gray[i] = (byte)(i < _width * _height ? 100 : 128);
            int total = 0;
            for (int tries = 0; tries < 3 && total == 0; tries++)
            {
                byte[] outBytes = Encode(gray);
                total += outBytes == null ? 0 : outBytes.Length;
            }
            ForceKeyframe(); // the real stream starts with an IDR
            return total > 0;
        }

        protected override void OnStreamChange()
        {
            // Encoders rarely change format; re-apply the first offered H.264 type
            IntPtr t;
            if (MfInterop.GetOutputAvailableType(Mft, OutId, 0, out t) >= 0 && t != IntPtr.Zero)
            {
                MfInterop.SetOutputType(Mft, OutId, t);
                MfInterop.Release(ref t);
            }
        }

        /// <summary>Changes the target bitrate while streaming. Returns false if the encoder can't (recreate it instead).</summary>
        public bool SetBitrate(int bitrate)
        {
            if (bitrate == _bitrate) return true;
            if (MfInterop.SetCodecUInt32(_codecApi, MfInterop.CODECAPI_AVEncCommonMeanBitRate, (uint)bitrate) < 0) return false;
            _bitrate = bitrate;
            return true;
        }

        /// <summary>Asks for an IDR on the next frame. Returns false if the encoder can't (caller should recreate it).</summary>
        public bool ForceKeyframe()
        {
            if (_forceKeyframeFailed) return false;
            int hr = MfInterop.SetCodecUInt32(_codecApi, MfInterop.CODECAPI_AVEncVideoForceKeyFrame, 1);
            if (hr < 0) { _forceKeyframeFailed = true; return false; }
            return true;
        }

        /// <summary>Encodes one NV12 frame (Width x Height). Returns Annex B bytes (possibly empty) or null if dropped.</summary>
        public byte[] Encode(byte[] nv12)
        {
            long duration = 10000000L / Math.Max(1, _fps);
            IntPtr sample = MfInterop.CreateSample(nv12, 0, _width * _height * 3 / 2, _frameIndex * duration, duration);
            _frameIndex++;
            try
            {
                var output = new System.IO.MemoryStream();
                bool taken = Process(sample, (buf, n) => output.Write(buf, 0, n), 40);
                if (!taken) return null;
                return output.ToArray();
            }
            finally
            {
                MfInterop.Release(ref sample);
            }
        }

        public override void Dispose()
        {
            MfInterop.Release(ref _codecApi);
            base.Dispose();
        }
    }

    /// <summary>A decoded NV12 picture (valid until the next Decode call).</summary>
    public sealed class DecodedFrame
    {
        public byte[] Nv12;
        public int Stride;
        public int UvOffset;
        public int CodedWidth;
        public int CodedHeight;
    }

    /// <summary>Microsoft H.264 decoder (software, low-latency mode) producing NV12.</summary>
    public sealed class H264Decoder : MfTransformBase
    {
        private int _codedW, _codedH, _stride;
        private long _frameIndex;
        private readonly DecodedFrame _frame = new DecodedFrame();
        private byte[] _nv12;

        private H264Decoder() { }

        private static int _available = -1;

        public static bool IsAvailable()
        {
            if (_available >= 0) return _available == 1;
            string err;
            H264Decoder d = TryCreate(out err);
            _available = d != null ? 1 : 0;
            if (d != null) d.Dispose();
            return _available == 1;
        }

        public static H264Decoder TryCreate(out string error)
        {
            error = null;
            var dec = new H264Decoder();
            try
            {
                MfInterop.EnsureStarted();
                Guid clsid = MfInterop.CLSID_MSH264DecoderMFT, iid = MfInterop.IID_IMFTransform;
                MfInterop.Check(MfInterop.CoCreateInstance(ref clsid, IntPtr.Zero, 1, ref iid, out dec.Mft), "Create Microsoft H.264 decoder");
                IntPtr attrs = MfInterop.GetAttributes(dec.Mft);
                if (attrs != IntPtr.Zero)
                {
                    MfInterop.SetUInt32(attrs, MfInterop.MF_LOW_LATENCY, 1);
                    MfInterop.Release(ref attrs);
                }
                dec.InitStreams();

                IntPtr inType = MfInterop.CreateVideoType(MfInterop.MFVideoFormat_H264, 0, 0, 0);
                try { MfInterop.Check(MfInterop.SetInputType(dec.Mft, dec.InId, inType), "Set H.264 input type"); }
                finally { MfInterop.Release(ref inType); }

                dec.SelectNv12Output();
                dec.RefreshOutputInfo();
                dec.BeginStreaming();
                return dec;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                dec.Dispose();
                return null;
            }
        }

        private void SelectNv12Output()
        {
            for (uint i = 0; ; i++)
            {
                IntPtr t;
                int hr = MfInterop.GetOutputAvailableType(Mft, OutId, i, out t);
                if (hr < 0 || t == IntPtr.Zero) throw new InvalidOperationException("Decoder offers no NV12 output.");
                try
                {
                    Guid sub = GetGuid(t, MfInterop.MF_MT_SUBTYPE);
                    if (sub == MfInterop.MFVideoFormat_NV12)
                    {
                        MfInterop.Check(MfInterop.SetOutputType(Mft, OutId, t), "Set NV12 output type");
                        ReadOutputGeometry();
                        return;
                    }
                }
                finally { MfInterop.Release(ref t); }
            }
        }

        private static Guid GetGuid(IntPtr attrs, Guid key)
        {
            // IMFAttributes::GetGUID (slot 10)
            IntPtr vtable = Marshal.ReadIntPtr(attrs);
            IntPtr fn = Marshal.ReadIntPtr(vtable, 10 * IntPtr.Size);
            var d = (GetGuidFn)Marshal.GetDelegateForFunctionPointer(fn, typeof(GetGuidFn));
            Guid v;
            return d(attrs, ref key, out v) >= 0 ? v : Guid.Empty;
        }

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int GetGuidFn(IntPtr self, ref Guid key, out Guid value);

        private void ReadOutputGeometry()
        {
            IntPtr t;
            if (MfInterop.GetOutputCurrentType(Mft, OutId, out t) < 0 || t == IntPtr.Zero) return;
            try
            {
                ulong size;
                if (MfInterop.TryGetUInt64(t, MfInterop.MF_MT_FRAME_SIZE, out size))
                {
                    _codedW = (int)(size >> 32);
                    _codedH = (int)(size & 0xFFFFFFFF);
                }
                uint stride;
                _stride = MfInterop.TryGetUInt32(t, MfInterop.MF_MT_DEFAULT_STRIDE, out stride) && (int)stride > 0 ? (int)stride : _codedW;
            }
            finally { MfInterop.Release(ref t); }
        }

        protected override void OnStreamChange()
        {
            SelectNv12Output();
        }

        /// <summary>
        /// Decodes one access unit. Returns the newest decoded picture, or null if the decoder needs more data.
        /// </summary>
        public DecodedFrame Decode(byte[] data, int offset, int length)
        {
            IntPtr sample = MfInterop.CreateSample(data, offset, length, _frameIndex * 166667, 166667);
            _frameIndex++;
            bool got = false;
            try
            {
                Process(sample, (buf, n) =>
                {
                    if (_codedW <= 0 || _codedH <= 0 || _stride <= 0) return;
                    int stride = _stride;
                    int rows = n / stride * 2 / 3;
                    if (rows < _codedH && n >= _codedW * _codedH * 3 / 2)
                    {
                        // Buffer is tightly packed even though the type reported a wider stride
                        stride = _codedW;
                        rows = n / stride * 2 / 3;
                    }
                    if (rows <= 0 || n < stride * rows * 3 / 2) return;
                    if (_nv12 == null || _nv12.Length < n) _nv12 = new byte[n];
                    Buffer.BlockCopy(buf, 0, _nv12, 0, n);
                    _frame.Nv12 = _nv12;
                    _frame.Stride = stride;
                    _frame.UvOffset = stride * rows;
                    _frame.CodedWidth = _codedW;
                    _frame.CodedHeight = Math.Min(_codedH, rows);
                    got = true;
                }, 0);
            }
            finally
            {
                MfInterop.Release(ref sample);
            }
            return got ? _frame : null;
        }
    }
}
