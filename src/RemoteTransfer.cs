using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace SecureRdpManager
{
    /// <summary>
    /// Wire formats for the shared clipboard and file transfer packets. All of them travel inside the
    /// existing E2E-encrypted channel (E2ESessionCipher), so the relay never sees file names or contents.
    /// Integers are little-endian.
    ///
    ///   ClipboardText : UTF-8 text
    ///   FileOffer     : uint32 id, int64 size, UTF-8 file name
    ///   FileChunk     : uint32 id, int64 offset, data
    ///   FileComplete  : uint32 id, 32-byte SHA-256 of the whole file
    ///   FileCancel    : uint32 id, byte direction (0 = sender aborted, 1 = receiver rejected), UTF-8 reason
    /// </summary>
    public static class TransferCodec
    {
        public const int MaxClipboardBytes = 1024 * 1024;   // 1 MB of UTF-8 text
        public const int FileChunkSize = 64 * 1024;         // well under the relay's 2 MB frame cap
        public const long MaxFileSize = 4L * 1024 * 1024 * 1024; // 4 GB
        public const int MaxFileNameBytes = 1024;

        public const byte CancelBySender = 0;
        public const byte CancelByReceiver = 1;

        public static byte[] EncodeClipboardText(string text)
        {
            return Encoding.UTF8.GetBytes(text ?? "");
        }

        public static bool TryDecodeClipboardText(byte[] payload, out string text)
        {
            text = null;
            if (payload == null || payload.Length > MaxClipboardBytes) return false;
            try
            {
                text = new UTF8Encoding(false, true).GetString(payload);
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static byte[] EncodeFileOffer(uint id, long size, string fileName)
        {
            byte[] name = Encoding.UTF8.GetBytes(fileName ?? "");
            byte[] buf = new byte[12 + name.Length];
            WriteUInt32(buf, 0, id);
            WriteInt64(buf, 4, size);
            Buffer.BlockCopy(name, 0, buf, 12, name.Length);
            return buf;
        }

        public static bool TryDecodeFileOffer(byte[] payload, out uint id, out long size, out string fileName)
        {
            id = 0; size = 0; fileName = null;
            if (payload == null || payload.Length < 13 || payload.Length > 12 + MaxFileNameBytes) return false;
            id = ReadUInt32(payload, 0);
            size = ReadInt64(payload, 4);
            try { fileName = new UTF8Encoding(false, true).GetString(payload, 12, payload.Length - 12); }
            catch { return false; }
            return size >= 0;
        }

        public static byte[] EncodeFileChunk(uint id, long offset, byte[] data, int dataOffset, int count)
        {
            byte[] buf = new byte[12 + count];
            WriteUInt32(buf, 0, id);
            WriteInt64(buf, 4, offset);
            Buffer.BlockCopy(data, dataOffset, buf, 12, count);
            return buf;
        }

        /// <summary>Decodes a chunk header; the data is payload[12..].</summary>
        public static bool TryDecodeFileChunk(byte[] payload, out uint id, out long offset, out int dataLength)
        {
            id = 0; offset = 0; dataLength = 0;
            if (payload == null || payload.Length < 12) return false;
            id = ReadUInt32(payload, 0);
            offset = ReadInt64(payload, 4);
            dataLength = payload.Length - 12;
            return offset >= 0 && dataLength <= FileChunkSize;
        }

        public static byte[] EncodeFileComplete(uint id, byte[] sha256)
        {
            byte[] buf = new byte[36];
            WriteUInt32(buf, 0, id);
            Buffer.BlockCopy(sha256, 0, buf, 4, 32);
            return buf;
        }

        public static bool TryDecodeFileComplete(byte[] payload, out uint id, out byte[] sha256)
        {
            id = 0; sha256 = null;
            if (payload == null || payload.Length != 36) return false;
            id = ReadUInt32(payload, 0);
            sha256 = new byte[32];
            Buffer.BlockCopy(payload, 4, sha256, 0, 32);
            return true;
        }

        public static byte[] EncodeFileCancel(uint id, byte direction, string reason)
        {
            byte[] msg = Encoding.UTF8.GetBytes(reason ?? "");
            if (msg.Length > 512) Array.Resize(ref msg, 512);
            byte[] buf = new byte[5 + msg.Length];
            WriteUInt32(buf, 0, id);
            buf[4] = direction;
            Buffer.BlockCopy(msg, 0, buf, 5, msg.Length);
            return buf;
        }

        public static bool TryDecodeFileCancel(byte[] payload, out uint id, out byte direction, out string reason)
        {
            id = 0; direction = 0; reason = "";
            if (payload == null || payload.Length < 5) return false;
            id = ReadUInt32(payload, 0);
            direction = payload[4];
            reason = Encoding.UTF8.GetString(payload, 5, payload.Length - 5);
            return direction == CancelBySender || direction == CancelByReceiver;
        }

        private static void WriteUInt32(byte[] b, int off, uint v)
        {
            b[off] = (byte)v;
            b[off + 1] = (byte)(v >> 8);
            b[off + 2] = (byte)(v >> 16);
            b[off + 3] = (byte)(v >> 24);
        }

        private static uint ReadUInt32(byte[] b, int off)
        {
            return (uint)(b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24));
        }

        private static void WriteInt64(byte[] b, int off, long v)
        {
            for (int i = 0; i < 8; i++) b[off + i] = (byte)(v >> (8 * i));
        }

        private static long ReadInt64(byte[] b, int off)
        {
            long v = 0;
            for (int i = 7; i >= 0; i--) v = (v << 8) | b[off + i];
            return v;
        }
    }

    public sealed class FileTransferProgress
    {
        public uint Id;
        public bool Incoming;
        public string FileName;
        public long TotalBytes;
        public long TransferredBytes;
        public bool Completed;
        public bool Failed;
        public string Error;
        /// <summary>Full path of the saved file, for completed incoming transfers.</summary>
        public string SavedPath;
    }

    /// <summary>
    /// Sends and receives files over the encrypted remote-control channel. Used identically on the
    /// Host (ScreenHostEngine) and the Viewer (RemoteViewerWindow), so files can go either way.
    ///
    /// Incoming files are written to a ".part" file in the receive folder and only renamed to their
    /// final (sanitized, never-overwriting) name after the size and SHA-256 match. On Windows the
    /// saved file is tagged with the Internet zone (Mark of the Web) so SmartScreen and Office
    /// treat it like a download.
    /// </summary>
    public sealed class FileTransferManager : IDisposable
    {
        public const int MaxConcurrentIncoming = 8;
        private const long ProgressStep = 512 * 1024;

        private sealed class Incoming
        {
            public uint Id;
            public string FileName;
            public string PartPath;
            public long Size;
            public long Received;
            public long LastReported;
            public FileStream Stream;
            public SHA256 Hash;
        }

        private volatile string _receiveFolder;
        private readonly Func<RemotePacketType, byte[], CancellationToken, Task> _send;
        private readonly object _lock = new object();
        private readonly Dictionary<uint, Incoming> _incoming = new Dictionary<uint, Incoming>();
        private readonly Dictionary<uint, CancellationTokenSource> _outgoing = new Dictionary<uint, CancellationTokenSource>();
        private readonly Dictionary<uint, string> _outgoingCancelReasons = new Dictionary<uint, string>();

        public event Action<FileTransferProgress> Progress;

        public FileTransferManager(string receiveFolder, Func<RemotePacketType, byte[], CancellationToken, Task> send)
        {
            if (string.IsNullOrWhiteSpace(receiveFolder)) throw new ArgumentException("Receive folder required.");
            if (send == null) throw new ArgumentNullException("send");
            _receiveFolder = receiveFolder;
            _send = send;
        }

        /// <summary>Where incoming files go. The unattended host changes it when someone signs in to the PC.</summary>
        public string ReceiveFolder
        {
            get { return _receiveFolder; }
            set
            {
                if (string.IsNullOrWhiteSpace(value)) throw new ArgumentException("Receive folder required.");
                _receiveFolder = value;
            }
        }

        /// <summary>
        /// Optional: wraps every file-system call (open, create, rename, delete). The SYSTEM desktop agent
        /// sets this to impersonate the signed-in user, so files are only ever read and written with that
        /// user's rights, never as SYSTEM. Each call is synchronous inside the scope.
        /// </summary>
        public Func<IDisposable> FileAccessScope { get; set; }

        private IDisposable BeginFileAccess()
        {
            var f = FileAccessScope;
            return f != null ? f() : null;
        }

        public static string DefaultReceiveFolder()
        {
            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (string.IsNullOrEmpty(profile)) profile = Path.GetTempPath();
            return Path.Combine(Path.Combine(profile, "Downloads"), "OneLink Received");
        }

        /// <summary>One-line, human-readable status for a transfer, for status bars.</summary>
        public static string Describe(FileTransferProgress p)
        {
            if (p == null) return "";
            string name = p.FileName ?? "file";
            if (p.Failed)
                return (p.Incoming ? "Could not receive " : "Could not send ") + name + ": " + (p.Error ?? "unknown error");
            if (p.Completed)
                return (p.Incoming ? "Received " : "Sent ") + name + " (" + FormatBytes(p.TotalBytes) + ")";
            int pct = p.TotalBytes <= 0 ? 0 : (int)Math.Min(100, p.TransferredBytes * 100 / p.TotalBytes);
            return (p.Incoming ? "Receiving " : "Sending ") + name + " — " + pct + "% of " + FormatBytes(p.TotalBytes);
        }

        public static string FormatBytes(long bytes)
        {
            if (bytes < 1024) return bytes + " B";
            if (bytes < 1024L * 1024) return (bytes / 1024.0).ToString("0.#") + " KB";
            if (bytes < 1024L * 1024 * 1024) return (bytes / (1024.0 * 1024)).ToString("0.#") + " MB";
            return (bytes / (1024.0 * 1024 * 1024)).ToString("0.##") + " GB";
        }

        public static bool IsTransferPacket(RemotePacketType type)
        {
            return type == RemotePacketType.FileOffer || type == RemotePacketType.FileChunk ||
                   type == RemotePacketType.FileComplete || type == RemotePacketType.FileCancel;
        }

        // ---------------------------------------------------------------- sending

        public async Task SendFileAsync(string path, CancellationToken token)
        {
            var info = new FileInfo(path);
            string name = info.Name;
            var progress = new FileTransferProgress { Incoming = false, FileName = name };

            bool exists;
            using (BeginFileAccess())
            {
                info.Refresh();
                exists = info.Exists;
            }
            if (!exists)
            {
                Fail(progress, "File not found.");
                return;
            }
            if (info.Length > TransferCodec.MaxFileSize)
            {
                Fail(progress, "File is larger than 4 GB.");
                return;
            }

            uint id = NewId();
            progress.Id = id;
            progress.TotalBytes = info.Length;

            var cts = CancellationTokenSource.CreateLinkedTokenSource(token);
            lock (_lock) _outgoing[id] = cts;

            try
            {
                await _send(RemotePacketType.FileOffer, TransferCodec.EncodeFileOffer(id, info.Length, name), cts.Token).ConfigureAwait(false);
                Raise(progress);

                FileStream opened;
                using (BeginFileAccess())
                    opened = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 81920, true);
                using (var fs = opened)
                using (var sha = SHA256.Create())
                {
                    byte[] buf = new byte[TransferCodec.FileChunkSize];
                    long offset = 0;
                    long lastReported = 0;
                    while (offset < info.Length)
                    {
                        cts.Token.ThrowIfCancellationRequested();
                        int toRead = (int)Math.Min(buf.Length, info.Length - offset);
                        int read = await fs.ReadAsync(buf, 0, toRead, cts.Token).ConfigureAwait(false);
                        if (read <= 0) throw new IOException("File changed size while sending.");
                        sha.TransformBlock(buf, 0, read, null, 0);
                        await _send(RemotePacketType.FileChunk, TransferCodec.EncodeFileChunk(id, offset, buf, 0, read), cts.Token).ConfigureAwait(false);
                        offset += read;
                        if (offset - lastReported >= ProgressStep)
                        {
                            lastReported = offset;
                            progress.TransferredBytes = offset;
                            Raise(progress);
                        }
                    }
                    sha.TransformFinalBlock(new byte[0], 0, 0);
                    await _send(RemotePacketType.FileComplete, TransferCodec.EncodeFileComplete(id, sha.Hash), cts.Token).ConfigureAwait(false);
                    progress.TransferredBytes = offset;
                }

                progress.Completed = true;
                Raise(progress);
            }
            catch (OperationCanceledException)
            {
                string reason;
                lock (_lock)
                {
                    if (!_outgoingCancelReasons.TryGetValue(id, out reason)) reason = null;
                }
                if (reason == null)
                {
                    // We cancelled (session closing or user) — tell the other side to drop the partial file.
                    TrySendCancel(id, TransferCodec.CancelBySender, "Sender cancelled.");
                    reason = "Cancelled.";
                }
                Fail(progress, reason);
            }
            catch (Exception ex)
            {
                TrySendCancel(id, TransferCodec.CancelBySender, ex.Message);
                Fail(progress, ex.Message);
            }
            finally
            {
                lock (_lock)
                {
                    _outgoing.Remove(id);
                    _outgoingCancelReasons.Remove(id);
                }
                cts.Dispose();
            }
        }

        // ---------------------------------------------------------------- receiving

        /// <summary>
        /// Handles one decrypted transfer packet. Must be called sequentially (from the receive loop)
        /// so chunks are written in order. Returns false if the packet was not a transfer packet.
        /// </summary>
        public bool HandlePacket(RemotePacketType type, byte[] payload)
        {
            switch (type)
            {
                case RemotePacketType.FileOffer: HandleOffer(payload); return true;
                case RemotePacketType.FileChunk: HandleChunk(payload); return true;
                case RemotePacketType.FileComplete: HandleComplete(payload); return true;
                case RemotePacketType.FileCancel: HandleCancel(payload); return true;
                default: return false;
            }
        }

        private void HandleOffer(byte[] payload)
        {
            uint id; long size; string rawName;
            if (!TransferCodec.TryDecodeFileOffer(payload, out id, out size, out rawName)) return;

            string name = SanitizeFileName(rawName);
            var progress = new FileTransferProgress { Id = id, Incoming = true, FileName = name, TotalBytes = size };

            lock (_lock)
            {
                if (_incoming.ContainsKey(id)) return; // duplicate offer — ignore
                if (_incoming.Count >= MaxConcurrentIncoming)
                {
                    Reject(id, progress, "Too many files in progress.");
                    return;
                }
            }
            if (size > TransferCodec.MaxFileSize)
            {
                Reject(id, progress, "File is larger than 4 GB.");
                return;
            }

            var inc = new Incoming { Id = id, FileName = name, Size = size };
            try
            {
                using (BeginFileAccess())
                {
                    Directory.CreateDirectory(_receiveFolder);
                    inc.PartPath = Path.Combine(_receiveFolder, "." + id.ToString("x8") + ".onelink-part");
                    inc.Stream = new FileStream(inc.PartPath, FileMode.Create, FileAccess.Write, FileShare.None);
                }
                inc.Hash = SHA256.Create();
            }
            catch (Exception ex)
            {
                DisposeIncoming(inc, true);
                Reject(id, progress, "Could not save file: " + ex.Message);
                return;
            }

            lock (_lock) _incoming[id] = inc;
            Raise(progress);
        }

        private void HandleChunk(byte[] payload)
        {
            uint id; long offset; int len;
            if (!TransferCodec.TryDecodeFileChunk(payload, out id, out offset, out len)) return;

            Incoming inc;
            lock (_lock)
            {
                if (!_incoming.TryGetValue(id, out inc)) return;
            }

            if (offset != inc.Received || inc.Received + len > inc.Size)
            {
                AbortIncoming(inc, "Received out-of-order or oversized data.", true);
                return;
            }

            try
            {
                inc.Stream.Write(payload, 12, len);
                inc.Hash.TransformBlock(payload, 12, len, null, 0);
                inc.Received += len;
            }
            catch (Exception ex)
            {
                AbortIncoming(inc, "Could not write file: " + ex.Message, true);
                return;
            }

            if (inc.Received - inc.LastReported >= ProgressStep)
            {
                inc.LastReported = inc.Received;
                Raise(new FileTransferProgress { Id = id, Incoming = true, FileName = inc.FileName, TotalBytes = inc.Size, TransferredBytes = inc.Received });
            }
        }

        private void HandleComplete(byte[] payload)
        {
            uint id; byte[] expected;
            if (!TransferCodec.TryDecodeFileComplete(payload, out id, out expected)) return;

            Incoming inc;
            lock (_lock)
            {
                if (!_incoming.TryGetValue(id, out inc)) return;
                _incoming.Remove(id);
            }

            if (inc.Received != inc.Size)
            {
                AbortIncoming(inc, "File ended early.", true);
                return;
            }

            inc.Hash.TransformFinalBlock(new byte[0], 0, 0);
            byte[] actual = inc.Hash.Hash;
            bool match = actual.Length == expected.Length;
            for (int i = 0; match && i < actual.Length; i++) match = actual[i] == expected[i];
            if (!match)
            {
                AbortIncoming(inc, "Checksum mismatch — file discarded.", true);
                return;
            }

            string finalPath;
            try
            {
                inc.Stream.Flush();
                inc.Stream.Dispose();
                inc.Stream = null;
                using (BeginFileAccess())
                {
                    finalPath = GetUniquePath(_receiveFolder, inc.FileName);
                    File.Move(inc.PartPath, finalPath);
                    MarkOfTheWeb.TryApply(finalPath);
                }
            }
            catch (Exception ex)
            {
                AbortIncoming(inc, "Could not save file: " + ex.Message, true);
                return;
            }
            DisposeIncoming(inc, false);

            Raise(new FileTransferProgress
            {
                Id = id, Incoming = true, FileName = Path.GetFileName(finalPath), TotalBytes = inc.Size,
                TransferredBytes = inc.Size, Completed = true, SavedPath = finalPath
            });
        }

        private void HandleCancel(byte[] payload)
        {
            uint id; byte direction; string reason;
            if (!TransferCodec.TryDecodeFileCancel(payload, out id, out direction, out reason)) return;
            if (string.IsNullOrWhiteSpace(reason)) reason = "Cancelled by the other side.";

            if (direction == TransferCodec.CancelBySender)
            {
                Incoming inc;
                lock (_lock)
                {
                    if (!_incoming.TryGetValue(id, out inc)) return;
                }
                AbortIncoming(inc, reason, false);
            }
            else
            {
                CancellationTokenSource cts;
                lock (_lock)
                {
                    if (!_outgoing.TryGetValue(id, out cts)) return;
                    _outgoingCancelReasons[id] = "Rejected by the other side: " + reason;
                }
                try { cts.Cancel(); } catch (ObjectDisposedException) { }
            }
        }

        /// <summary>Cancels every transfer in both directions (session ended). Partial files are deleted.</summary>
        public void CancelAll(string reason)
        {
            CancelAll(reason, false);
        }

        /// <summary>Cancels every transfer; with <paramref name="notifyPeer"/> the other side is told why.</summary>
        public void CancelAll(string reason, bool notifyPeer)
        {
            List<Incoming> incoming;
            List<CancellationTokenSource> outgoing;
            lock (_lock)
            {
                incoming = new List<Incoming>(_incoming.Values);
                outgoing = new List<CancellationTokenSource>(_outgoing.Values);
            }
            foreach (var inc in incoming) AbortIncoming(inc, reason, notifyPeer);
            foreach (var cts in outgoing)
            {
                try { cts.Cancel(); } catch (ObjectDisposedException) { }
            }
        }

        public int ActiveIncomingCount { get { lock (_lock) return _incoming.Count; } }
        public int ActiveOutgoingCount { get { lock (_lock) return _outgoing.Count; } }

        private void AbortIncoming(Incoming inc, string reason, bool notifySender)
        {
            lock (_lock) _incoming.Remove(inc.Id);
            DisposeIncoming(inc, true);
            if (notifySender) TrySendCancel(inc.Id, TransferCodec.CancelByReceiver, reason);
            Raise(new FileTransferProgress
            {
                Id = inc.Id, Incoming = true, FileName = inc.FileName, TotalBytes = inc.Size,
                TransferredBytes = inc.Received, Failed = true, Error = reason
            });
        }

        private void Reject(uint id, FileTransferProgress progress, string reason)
        {
            TrySendCancel(id, TransferCodec.CancelByReceiver, reason);
            Fail(progress, reason);
        }

        private void DisposeIncoming(Incoming inc, bool deletePart)
        {
            if (inc.Stream != null) { try { inc.Stream.Dispose(); } catch { } inc.Stream = null; }
            if (inc.Hash != null) { try { inc.Hash.Dispose(); } catch { } inc.Hash = null; }
            if (deletePart && inc.PartPath != null)
            {
                try
                {
                    using (BeginFileAccess())
                    {
                        if (File.Exists(inc.PartPath)) File.Delete(inc.PartPath);
                    }
                }
                catch { }
            }
        }

        private void TrySendCancel(uint id, byte direction, string reason)
        {
            try
            {
                var unused = _send(RemotePacketType.FileCancel, TransferCodec.EncodeFileCancel(id, direction, reason), CancellationToken.None);
            }
            catch { }
        }

        private void Fail(FileTransferProgress p, string error)
        {
            p.Failed = true;
            p.Error = error;
            Raise(p);
        }

        private void Raise(FileTransferProgress p)
        {
            var h = Progress;
            if (h == null) return;
            // Hand out a copy so handlers on other threads never see later mutations.
            var copy = new FileTransferProgress
            {
                Id = p.Id, Incoming = p.Incoming, FileName = p.FileName, TotalBytes = p.TotalBytes,
                TransferredBytes = p.TransferredBytes, Completed = p.Completed, Failed = p.Failed,
                Error = p.Error, SavedPath = p.SavedPath
            };
            try { h(copy); } catch { }
        }

        private static uint NewId()
        {
            byte[] b = new byte[4];
            using (var rng = new RNGCryptoServiceProvider()) rng.GetBytes(b);
            return BitConverter.ToUInt32(b, 0);
        }

        // ---------------------------------------------------------------- file name safety

        private static readonly string[] ReservedNames =
        {
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
        };

        /// <summary>
        /// Reduces a remote-supplied name to a plain Windows file name: no directories, no drive or
        /// stream syntax, no control or reserved characters, no reserved device names.
        /// </summary>
        public static string SanitizeFileName(string raw)
        {
            string name = raw ?? "";
            int slash = Math.Max(name.LastIndexOf('/'), name.LastIndexOf('\\'));
            if (slash >= 0) name = name.Substring(slash + 1);

            var sb = new StringBuilder(name.Length);
            foreach (char c in name)
            {
                if (c < 32 || c == 127 || c == '<' || c == '>' || c == ':' || c == '"' || c == '|' || c == '?' || c == '*')
                    sb.Append('_');
                else
                    sb.Append(c);
            }
            name = sb.ToString().Trim().TrimEnd('.', ' ');
            while (name.StartsWith(".")) name = name.Substring(1);

            if (name.Length == 0) name = "received-file";

            string stem = name;
            int dot = stem.IndexOf('.');
            if (dot >= 0) stem = stem.Substring(0, dot);
            foreach (string r in ReservedNames)
            {
                if (string.Equals(stem.TrimEnd(' '), r, StringComparison.OrdinalIgnoreCase))
                {
                    name = "_" + name;
                    break;
                }
            }

            if (name.Length > 180)
            {
                string ext = Path.GetExtension(name);
                if (ext.Length > 20) ext = "";
                name = name.Substring(0, 180 - ext.Length) + ext;
            }
            return name;
        }

        /// <summary>Returns folder\name, or folder\name (1).ext etc. so an existing file is never overwritten.</summary>
        public static string GetUniquePath(string folder, string fileName)
        {
            string candidate = Path.Combine(folder, fileName);
            if (!File.Exists(candidate) && !Directory.Exists(candidate)) return candidate;

            string stem = Path.GetFileNameWithoutExtension(fileName);
            string ext = Path.GetExtension(fileName);
            for (int i = 1; i < 10000; i++)
            {
                candidate = Path.Combine(folder, stem + " (" + i + ")" + ext);
                if (!File.Exists(candidate) && !Directory.Exists(candidate)) return candidate;
            }
            return Path.Combine(folder, stem + " (" + Guid.NewGuid().ToString("N").Substring(0, 8) + ")" + ext);
        }

        public void Dispose()
        {
            CancelAll("Session closed.");
        }
    }

    /// <summary>
    /// Writes the Zone.Identifier alternate data stream ("Mark of the Web") so Windows treats a
    /// received file like an internet download (SmartScreen prompt, Office Protected View).
    /// </summary>
    public static class MarkOfTheWeb
    {
        private const uint GENERIC_WRITE = 0x40000000;
        private const uint CREATE_ALWAYS = 2;
        private const uint FILE_ATTRIBUTE_NORMAL = 0x80;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
            IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        public static bool TryApply(string path)
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT) return false;
            try
            {
                using (SafeFileHandle h = CreateFileW(path + ":Zone.Identifier", GENERIC_WRITE, 0, IntPtr.Zero, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero))
                {
                    if (h.IsInvalid) return false;
                    using (var fs = new FileStream(h, FileAccess.Write))
                    {
                        byte[] content = Encoding.ASCII.GetBytes("[ZoneTransfer]\r\nZoneId=3\r\n");
                        fs.Write(content, 0, content.Length);
                    }
                }
                return true;
            }
            catch
            {
                return false;
            }
        }
    }
}
