using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;

namespace SecureRdpManager
{
    /// <summary>One screen packet in a recording.</summary>
    public sealed class RecordingEntry
    {
        public long Milliseconds;
        public RemotePacketType Type;
        public bool IsKeyframe;
        public long Offset;   // payload position in the file
        public int Length;
    }

    /// <summary>
    /// Session recordings (.onelinkrec), made by the viewer. The file holds the decrypted screen packets exactly as
    /// the host sent them (JPEG regions, already compressed), with a time stamp each, so recording costs no CPU and
    /// about the same disk space as the session's bandwidth. OneLink's own player replays them.
    ///
    /// Layout: "OLREC" + version byte + int32 metadata length + UTF-8 JSON metadata, then records of
    /// uint32 milliseconds, byte packet type, byte flags (1 = keyframe), int32 length, payload. A file cut short
    /// (crash, full disk) still plays up to its last whole record.
    /// </summary>
    public sealed class SessionRecordingWriter : IDisposable
    {
        public const string Extension = ".onelinkrec";
        internal static readonly byte[] Magic = Encoding.ASCII.GetBytes("OLREC");
        internal const byte Version = 1;
        internal const int RecordHeaderBytes = 10;

        private readonly object _lock = new object();
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private FileStream _file;
        private bool _seenKeyframe;
        private long _bytes;
        private long _lastMs;

        public string FilePath { get; private set; }

        public SessionRecordingWriter(string path, string partnerId, string remoteName, DateTime startedUtc)
        {
            FilePath = path;
            string dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            _file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read, 1 << 16);
            var meta = new Dictionary<string, object>
            {
                { "partnerId", RemoteProtocol.NormalizeDigits(partnerId) },
                { "remoteName", remoteName ?? "" },
                { "startedUtc", startedUtc.ToUniversalTime().ToString("o") },
                { "app", AppVersion.ProductName + " " + AppVersion.Current }
            };
            byte[] metaBytes = Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(meta));
            _file.Write(Magic, 0, Magic.Length);
            _file.WriteByte(Version);
            _file.Write(BitConverter.GetBytes(metaBytes.Length), 0, 4);
            _file.Write(metaBytes, 0, metaBytes.Length);
            _bytes = _file.Position;
        }

        /// <summary>Recordings folder: Videos\OneLink Recordings.</summary>
        public static string DefaultFolder()
        {
            string videos = Environment.GetFolderPath(Environment.SpecialFolder.MyVideos);
            if (string.IsNullOrEmpty(videos)) videos = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            return Path.Combine(videos, "OneLink Recordings");
        }

        /// <summary>"482 915 307 2026-12-16 14.05.33.onelinkrec", with a counter when the name is taken.</summary>
        public static string NewFilePath(string folder, string partnerId, DateTime localTime)
        {
            string id = RemoteProtocol.FormatPartnerId(partnerId);
            string baseName = (string.IsNullOrEmpty(id) ? "Session" : id) + " " + localTime.ToString("yyyy-MM-dd HH.mm.ss");
            string path = Path.Combine(folder, baseName + Extension);
            for (int i = 2; File.Exists(path) && i < 1000; i++)
                path = Path.Combine(folder, baseName + " (" + i + ")" + Extension);
            return path;
        }

        public static bool IsRecordedType(RemotePacketType type)
        {
            return type == RemotePacketType.ScreenFrame || type == RemotePacketType.ScreenUpdate;
        }

        /// <summary>True once the first full picture arrived; packets before it are dropped.</summary>
        public bool HasPicture { get { lock (_lock) return _seenKeyframe; } }
        public long BytesWritten { get { lock (_lock) return _bytes; } }
        public TimeSpan Duration { get { return _clock.Elapsed; } }

        public bool Write(RemotePacketType type, byte[] payload)
        {
            return Write(type, payload, _clock.ElapsedMilliseconds);
        }

        /// <summary>Appends a screen packet. Returns false when it was skipped (not a screen packet, no picture yet, closed).</summary>
        public bool Write(RemotePacketType type, byte[] payload, long milliseconds)
        {
            if (!IsRecordedType(type) || payload == null) return false;
            bool key = IsKeyframePacket(type, payload);
            lock (_lock)
            {
                if (_file == null) return false;
                if (!_seenKeyframe && !key) return false;
                _seenKeyframe = true;
                long ms = Math.Max(_lastMs, Math.Min(milliseconds, uint.MaxValue));
                _lastMs = ms;
                byte[] head = new byte[RecordHeaderBytes];
                Buffer.BlockCopy(BitConverter.GetBytes((uint)ms), 0, head, 0, 4);
                head[4] = (byte)type;
                head[5] = (byte)(key ? 1 : 0);
                Buffer.BlockCopy(BitConverter.GetBytes(payload.Length), 0, head, 6, 4);
                _file.Write(head, 0, head.Length);
                _file.Write(payload, 0, payload.Length);
                _bytes += head.Length + payload.Length;
                return true;
            }
        }

        internal static bool IsKeyframePacket(RemotePacketType type, byte[] payload)
        {
            if (type == RemotePacketType.ScreenFrame) return true; // legacy full frames stand alone
            ScreenUpdate upd;
            return type == RemotePacketType.ScreenUpdate && PacketCodec.TryDecodeScreenUpdate(payload, out upd) && upd.IsKeyframe;
        }

        public void Dispose()
        {
            lock (_lock)
            {
                if (_file == null) return;
                try { _file.Flush(); } catch { }
                _file.Dispose();
                _file = null;
            }
        }
    }

    public sealed class SessionRecordingReader : IDisposable
    {
        private readonly FileStream _file;

        public string PartnerId { get; private set; }
        public string RemoteName { get; private set; }
        public DateTime StartedUtc { get; private set; }
        public List<RecordingEntry> Entries { get; private set; }
        public long DurationMs { get { return Entries.Count == 0 ? 0 : Entries[Entries.Count - 1].Milliseconds; } }

        private SessionRecordingReader(FileStream file)
        {
            _file = file;
            Entries = new List<RecordingEntry>();
        }

        /// <summary>Opens a recording and indexes it. Throws InvalidDataException for files that aren't recordings.</summary>
        public static SessionRecordingReader Open(string path)
        {
            var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var r = new SessionRecordingReader(fs);
            try
            {
                r.ReadIndex();
                return r;
            }
            catch
            {
                fs.Dispose();
                throw;
            }
        }

        private void ReadIndex()
        {
            byte[] magic = ReadExact(SessionRecordingWriter.Magic.Length + 1 + 4);
            for (int i = 0; i < SessionRecordingWriter.Magic.Length; i++)
                if (magic == null || magic[i] != SessionRecordingWriter.Magic[i]) throw new InvalidDataException("This is not a OneLink recording.");
            if (magic[5] != SessionRecordingWriter.Version) throw new InvalidDataException("This recording was made by a newer version of OneLink.");
            int metaLen = BitConverter.ToInt32(magic, 6);
            if (metaLen < 0 || metaLen > 64 * 1024) throw new InvalidDataException("The recording's header is damaged.");
            byte[] metaBytes = ReadExact(metaLen);
            if (metaBytes == null) throw new InvalidDataException("The recording's header is damaged.");
            try
            {
                var meta = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(Encoding.UTF8.GetString(metaBytes));
                object v;
                PartnerId = meta.TryGetValue("partnerId", out v) && v != null ? v.ToString() : "";
                RemoteName = meta.TryGetValue("remoteName", out v) && v != null ? v.ToString() : "";
                DateTime started;
                StartedUtc = meta.TryGetValue("startedUtc", out v) && v != null &&
                             DateTime.TryParse(v.ToString(), null, System.Globalization.DateTimeStyles.RoundtripKind, out started)
                    ? started.ToUniversalTime() : DateTime.MinValue;
            }
            catch (Exception ex)
            {
                throw new InvalidDataException("The recording's header is damaged.", ex);
            }

            long length = _file.Length;
            while (true)
            {
                long at = _file.Position;
                if (at + SessionRecordingWriter.RecordHeaderBytes > length) break;
                byte[] head = ReadExact(SessionRecordingWriter.RecordHeaderBytes);
                if (head == null) break;
                int len = BitConverter.ToInt32(head, 6);
                var type = (RemotePacketType)head[4];
                if (len < 0 || len > 64 * 1024 * 1024 || !SessionRecordingWriter.IsRecordedType(type)) break; // damaged from here
                long payloadAt = _file.Position;
                if (payloadAt + len > length) break; // cut short
                Entries.Add(new RecordingEntry
                {
                    Milliseconds = BitConverter.ToUInt32(head, 0),
                    Type = type,
                    IsKeyframe = (head[5] & 1) != 0,
                    Offset = payloadAt,
                    Length = len
                });
                _file.Position = payloadAt + len;
            }
        }

        private byte[] ReadExact(int count)
        {
            byte[] b = new byte[count];
            int got = 0;
            while (got < count)
            {
                int n = _file.Read(b, got, count - got);
                if (n <= 0) return null;
                got += n;
            }
            return b;
        }

        public byte[] ReadPayload(RecordingEntry e)
        {
            lock (_file)
            {
                _file.Position = e.Offset;
                return ReadExact(e.Length);
            }
        }

        /// <summary>Index of the last keyframe at or before <paramref name="ms"/> (0 when none), where a seek starts drawing.</summary>
        public int KeyframeIndexAtOrBefore(long ms)
        {
            int best = 0;
            for (int i = 0; i < Entries.Count && Entries[i].Milliseconds <= ms; i++)
                if (Entries[i].IsKeyframe) best = i;
            return best;
        }

        public void Dispose()
        {
            _file.Dispose();
        }
    }
}
