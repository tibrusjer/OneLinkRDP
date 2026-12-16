using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace SecureRdpManager
{
    public static class RelayHelper
    {
        private static readonly Regex RoomTokenRegex = new Regex("^[A-Za-z0-9_-]{32,128}$", RegexOptions.Compiled);

        public static string GenerateRoomToken()
        {
            byte[] bytes = new byte[32]; // 256 bits of entropy
            using (var rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(bytes);
            }
            return Convert.ToBase64String(bytes)
                .Replace('+', '-')
                .Replace('/', '_')
                .TrimEnd('=');
        }

        public static bool IsValidRoomToken(string token)
        {
            return !string.IsNullOrWhiteSpace(token) && RoomTokenRegex.IsMatch(token.Trim());
        }

        public static string NormalizeAndValidateRelayUrl(string rawUrl, out string error)
        {
            error = null;
            if (string.IsNullOrWhiteSpace(rawUrl))
            {
                error = "Relay server URL is empty.";
                return null;
            }

            string trimmed = rawUrl.Trim();
            for (int i = 0; i < trimmed.Length; i++)
            {
                if (char.IsControl(trimmed[i]))
                {
                    error = "Relay URL contains invalid control characters.";
                    return null;
                }
            }

            // Allow pasting https://my-relay.fly.dev and normalize to wss://
            if (trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                trimmed = "wss://" + trimmed.Substring("https://".Length);
            else if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
                trimmed = "ws://" + trimmed.Substring("http://".Length);

            Uri uri;
            if (!Uri.TryCreate(trimmed, UriKind.Absolute, out uri))
            {
                error = "Relay URL is not a valid URL.";
                return null;
            }

            bool isLoopback = string.Equals(uri.Host, "127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(uri.Host, "localhost", StringComparison.OrdinalIgnoreCase);

            if (string.Equals(uri.Scheme, "ws", StringComparison.OrdinalIgnoreCase))
            {
                if (!isLoopback)
                {
                    error = "Security policy: remote relay servers must use encrypted wss:// (TLS).";
                    return null;
                }
            }
            else if (!string.Equals(uri.Scheme, "wss", StringComparison.OrdinalIgnoreCase))
            {
                error = "Relay URL must start with wss:// (or https://).";
                return null;
            }

            string baseStr = uri.GetLeftPart(UriPartial.Authority);
            string path = (uri.AbsolutePath ?? "").TrimEnd('/');
            if (string.IsNullOrEmpty(path))
                path = "/ws";
            else if (!path.EndsWith("/ws", StringComparison.OrdinalIgnoreCase))
                path = path + "/ws";

            return baseStr + path;
        }

        public static Uri BuildWsEndpoint(string normalizedRelayUrl, string role, string roomToken)
        {
            return new Uri(string.Format("{0}?role={1}&room={2}",
                normalizedRelayUrl,
                Uri.EscapeDataString(role),
                Uri.EscapeDataString(roomToken)));
        }
    }

    /// <summary>
    /// Host-side outbound WSS bridge: connects to the self-hosted relay server and forwards
    /// incoming viewer streams strictly to local Windows RDP (127.0.0.1:&lt;localRdpPort&gt;).
    /// </summary>
    public class RelayHostBridge : IDisposable
    {
        private readonly string _relayWsUrl;
        private readonly string _roomToken;
        private readonly string _relaySecret;
        private readonly int _localRdpPort;

        private CancellationTokenSource _cts;
        private ClientWebSocket _ws;
        private readonly object _tcpLock = new object();
        private TcpClient _activeTcp;
        private CancellationTokenSource _tcpCts;
        private readonly SemaphoreSlim _wsSendLock = new SemaphoreSlim(1, 1);

        public event Action<string> StatusChanged;
        public string RoomToken { get { return _roomToken; } }
        public string RelayWsUrl { get { return _relayWsUrl; } }
        public bool IsRunning { get; private set; }

        public RelayHostBridge(string relayUrl, string roomToken, int localRdpPort, string relaySecret)
        {
            string err;
            _relayWsUrl = RelayHelper.NormalizeAndValidateRelayUrl(relayUrl, out err);
            if (err != null) throw new ArgumentException(err);
            if (!RelayHelper.IsValidRoomToken(roomToken))
                throw new ArgumentException("Invalid relay room token.");

            _roomToken = roomToken.Trim();
            _localRdpPort = localRdpPort > 0 ? localRdpPort : 3389;
            _relaySecret = (relaySecret ?? "").Trim();
        }

        public async Task StartAsync()
        {
            Stop();
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;

            _cts = new CancellationTokenSource();
            _ws = new ClientWebSocket();
            _ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
            if (!string.IsNullOrEmpty(_relaySecret))
                _ws.Options.SetRequestHeader("X-Relay-Secret", _relaySecret);

            Uri endpoint = RelayHelper.BuildWsEndpoint(_relayWsUrl, "host", _roomToken);
            using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token))
            {
                // 45s timeout allows Render Free tier containers to wake cleanly from cold start
                connectCts.CancelAfter(45000);
                await _ws.ConnectAsync(endpoint, connectCts.Token).ConfigureAwait(false);
            }

            // Wait for initial {"type":"registered"} handshake
            string firstMsg = await ReceiveTextHandshakeAsync(_ws, _cts.Token).ConfigureAwait(false);
            if (firstMsg == null || !firstMsg.Contains("registered"))
                throw new IOException("Relay server did not acknowledge host registration.");

            IsRunning = true;
            RaiseStatus("Internet relay active — waiting for viewer...");

            // Run receive loop in background
            var token = _cts.Token;
            var unused = Task.Run(() => ReceiveLoopAsync(token), token);
        }

        private async Task ReceiveLoopAsync(CancellationToken token)
        {
            byte[] buffer = new byte[65536];
            try
            {
                while (!token.IsCancellationRequested && _ws != null && _ws.State == WebSocketState.Open)
                {
                    using (var ms = new MemoryStream())
                    {
                        WebSocketReceiveResult result;
                        do
                        {
                            result = await _ws.ReceiveAsync(new ArraySegment<byte>(buffer), token).ConfigureAwait(false);
                            if (result.MessageType == WebSocketMessageType.Close)
                                return;
                            if (result.Count > 0)
                                ms.Write(buffer, 0, result.Count);
                        }
                        while (!result.EndOfMessage);

                        if (result.MessageType == WebSocketMessageType.Text)
                        {
                            string text = Encoding.UTF8.GetString(ms.ToArray());
                            if (text.Contains("peer_joined"))
                            {
                                await AttachLocalRdpAsync(token).ConfigureAwait(false);
                            }
                            else if (text.Contains("peer_left"))
                            {
                                CloseActiveTcp();
                                RaiseStatus("Viewer disconnected — waiting for next connection...");
                            }
                        }
                        else if (result.MessageType == WebSocketMessageType.Binary)
                        {
                            NetworkStream ns = GetActiveTcpStream();
                            if (ns != null)
                            {
                                byte[] data = ms.ToArray();
                                try
                                {
                                    await ns.WriteAsync(data, 0, data.Length, token).ConfigureAwait(false);
                                }
                                catch
                                {
                                    CloseActiveTcp();
                                }
                            }
                        }
                    }
                }
            }
            catch
            {
                // Expected on stop/disconnect
            }
            finally
            {
                CloseActiveTcp();
                IsRunning = false;
                RaiseStatus("Internet relay stopped.");
            }
        }

        private async Task AttachLocalRdpAsync(CancellationToken parentToken)
        {
            CloseActiveTcp();
            bool connectFailed = false;
            try
            {
                var tcp = new TcpClient();
                tcp.NoDelay = true;
                await tcp.ConnectAsync(IPAddress.Loopback, _localRdpPort).ConfigureAwait(false);

                var tcpCts = CancellationTokenSource.CreateLinkedTokenSource(parentToken);
                lock (_tcpLock)
                {
                    _activeTcp = tcp;
                    _tcpCts = tcpCts;
                }

                RaiseStatus("Viewer connected via internet relay -> local RDP (127.0.0.1:" + _localRdpPort + ")");
                var unused = Task.Run(() => PumpLocalTcpToWsAsync(tcp, tcpCts.Token), tcpCts.Token);
            }
            catch (Exception ex)
            {
                RaiseStatus("Viewer joined, but local RDP (127.0.0.1:" + _localRdpPort + ") refused connection: " + ex.Message);
                connectFailed = true;
            }

            if (connectFailed)
            {
                await NotifyLocalClosedAsync(parentToken).ConfigureAwait(false);
            }
        }

        private async Task NotifyLocalClosedAsync(CancellationToken token)
        {
            try
            {
                if (_ws == null || _ws.State != WebSocketState.Open || token.IsCancellationRequested) return;
                byte[] msg = Encoding.UTF8.GetBytes("{\"type\":\"local_closed\"}");
                await _wsSendLock.WaitAsync(token).ConfigureAwait(false);
                try
                {
                    if (_ws != null && _ws.State == WebSocketState.Open)
                        await _ws.SendAsync(new ArraySegment<byte>(msg), WebSocketMessageType.Text, true, token).ConfigureAwait(false);
                }
                finally
                {
                    _wsSendLock.Release();
                }
            }
            catch { }
        }

        private async Task PumpLocalTcpToWsAsync(TcpClient tcp, CancellationToken token)
        {
            byte[] buf = new byte[32768];
            bool cancelledExternally = false;
            try
            {
                NetworkStream ns = tcp.GetStream();
                while (!token.IsCancellationRequested && _ws != null && _ws.State == WebSocketState.Open)
                {
                    int read = await ns.ReadAsync(buf, 0, buf.Length, token).ConfigureAwait(false);
                    if (read <= 0) break;

                    await _wsSendLock.WaitAsync(token).ConfigureAwait(false);
                    try
                    {
                        if (_ws != null && _ws.State == WebSocketState.Open)
                        {
                            await _ws.SendAsync(new ArraySegment<byte>(buf, 0, read), WebSocketMessageType.Binary, true, token).ConfigureAwait(false);
                        }
                    }
                    finally
                    {
                        _wsSendLock.Release();
                    }
                }
            }
            catch { }
            finally
            {
                cancelledExternally = token.IsCancellationRequested;
                CloseActiveTcp();
            }

            if (!cancelledExternally)
                await NotifyLocalClosedAsync(CancellationToken.None).ConfigureAwait(false);
        }

        private NetworkStream GetActiveTcpStream()
        {
            lock (_tcpLock)
            {
                if (_activeTcp != null && _activeTcp.Connected)
                {
                    try { return _activeTcp.GetStream(); } catch { return null; }
                }
                return null;
            }
        }

        private void CloseActiveTcp()
        {
            lock (_tcpLock)
            {
                if (_tcpCts != null)
                {
                    try { _tcpCts.Cancel(); } catch { }
                    _tcpCts.Dispose();
                    _tcpCts = null;
                }
                if (_activeTcp != null)
                {
                    try { _activeTcp.Close(); } catch { }
                    _activeTcp = null;
                }
            }
        }

        private static async Task<string> ReceiveTextHandshakeAsync(ClientWebSocket ws, CancellationToken token)
        {
            byte[] buf = new byte[2048];
            using (var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                timeoutCts.CancelAfter(8000);
                var res = await ws.ReceiveAsync(new ArraySegment<byte>(buf), timeoutCts.Token).ConfigureAwait(false);
                if (res.MessageType == WebSocketMessageType.Text)
                    return Encoding.UTF8.GetString(buf, 0, res.Count);
                return null;
            }
        }

        private void RaiseStatus(string msg)
        {
            var h = StatusChanged;
            if (h != null) h(msg);
        }

        public void Stop()
        {
            IsRunning = false;
            CloseActiveTcp();
            if (_cts != null)
            {
                try { _cts.Cancel(); } catch { }
                _cts.Dispose();
                _cts = null;
            }
            if (_ws != null)
            {
                try { _ws.Abort(); _ws.Dispose(); } catch { }
                _ws = null;
            }
        }

        public void Dispose()
        {
            Stop();
            _wsSendLock.Dispose();
        }
    }

    /// <summary>
    /// Client-side local loopback TCP -> WSS relay bridge.
    /// Pre-verifies that the remote host is online on the relay room before returning the
    /// local 127.0.0.1:&lt;port&gt; endpoint for mstsc.exe to connect to.
    /// </summary>
    public class RelayClientBridge : IDisposable
    {
        private readonly string _relayWsUrl;
        private readonly string _roomToken;
        private readonly string _relaySecret;

        public static readonly IPAddress TunnelBindAddress = IPAddress.Parse("127.0.0.2");

        private TcpListener _listener;
        private CancellationTokenSource _cts;
        private ClientWebSocket _preconnectedWs;
        private long _bytesSent;
        private long _bytesReceived;

        public int LocalPort { get; private set; }
        public long BytesSent { get { return Interlocked.Read(ref _bytesSent); } }
        public long BytesReceived { get { return Interlocked.Read(ref _bytesReceived); } }
        public string RelayWsUrl { get { return _relayWsUrl; } }

        public RelayClientBridge(string relayUrl, string roomToken, string relaySecret)
        {
            string err;
            _relayWsUrl = RelayHelper.NormalizeAndValidateRelayUrl(relayUrl, out err);
            if (err != null) throw new ArgumentException(err);
            if (!RelayHelper.IsValidRoomToken(roomToken))
                throw new ArgumentException("Invalid relay room token.");

            _roomToken = roomToken.Trim();
            _relaySecret = (relaySecret ?? "").Trim();
        }

        public async Task<int> StartAsync()
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            _cts = new CancellationTokenSource();

            // Pre-connect first WebSocket so we verify the host is actually online before launching mstsc.exe
            _preconnectedWs = await ConnectClientWsAsync(_cts.Token).ConfigureAwait(false);

            // Bind strictly to 127.0.0.2 (avoids mstsc.exe's 127.0.0.1 self-session restriction while staying local-only)
            _listener = new TcpListener(TunnelBindAddress, 0);
            _listener.Start();
            LocalPort = ((IPEndPoint)_listener.LocalEndpoint).Port;

            var token = _cts.Token;
            var unused = Task.Run(() => AcceptLoopAsync(token), token);
            return LocalPort;
        }

        private async Task<ClientWebSocket> ConnectClientWsAsync(CancellationToken token)
        {
            var ws = new ClientWebSocket();
            ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
            if (!string.IsNullOrEmpty(_relaySecret))
                ws.Options.SetRequestHeader("X-Relay-Secret", _relaySecret);

            Uri endpoint = RelayHelper.BuildWsEndpoint(_relayWsUrl, "client", _roomToken);
            using (var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                timeoutCts.CancelAfter(45000);
                try
                {
                    await ws.ConnectAsync(endpoint, timeoutCts.Token).ConfigureAwait(false);
                }
                catch
                {
                    ws.Dispose();
                    throw;
                }

                // Wait for {"type":"peer_joined"}
                byte[] buf = new byte[1024];
                var res = await ws.ReceiveAsync(new ArraySegment<byte>(buf), timeoutCts.Token).ConfigureAwait(false);
                string msg = res.MessageType == WebSocketMessageType.Text
                    ? Encoding.UTF8.GetString(buf, 0, res.Count)
                    : "";
                if (!msg.Contains("peer_joined"))
                {
                    ws.Dispose();
                    throw new IOException("Relay server did not pair with remote host.");
                }
            }
            return ws;
        }

        private async Task AcceptLoopAsync(CancellationToken token)
        {
            try
            {
                while (!token.IsCancellationRequested)
                {
                    TcpClient tcp = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
                    tcp.NoDelay = true;

                    ClientWebSocket ws = Interlocked.Exchange(ref _preconnectedWs, null);
                    var unused = Task.Run(() => HandleAcceptedTcpAsync(tcp, ws, token), token);
                }
            }
            catch { }
        }

        private async Task HandleAcceptedTcpAsync(TcpClient tcp, ClientWebSocket ws, CancellationToken token)
        {
            try
            {
                if (ws == null)
                {
                    ws = await ConnectClientWsAsync(token).ConfigureAwait(false);
                }

                using (tcp)
                using (ws)
                using (var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(token))
                {
                    NetworkStream ns = tcp.GetStream();
                    Task t1 = PumpTcpToWsAsync(ns, ws, linkedCts.Token);
                    Task t2 = PumpWsToTcpAsync(ws, ns, linkedCts.Token);
                    await Task.WhenAny(t1, t2).ConfigureAwait(false);
                    linkedCts.Cancel();
                }
            }
            catch
            {
                try { tcp.Close(); } catch { }
                if (ws != null) { try { ws.Dispose(); } catch { } }
            }
        }

        private async Task PumpTcpToWsAsync(NetworkStream ns, ClientWebSocket ws, CancellationToken token)
        {
            byte[] buf = new byte[32768];
            try
            {
                while (!token.IsCancellationRequested && ws.State == WebSocketState.Open)
                {
                    int read = await ns.ReadAsync(buf, 0, buf.Length, token).ConfigureAwait(false);
                    if (read <= 0) break;
                    await ws.SendAsync(new ArraySegment<byte>(buf, 0, read), WebSocketMessageType.Binary, true, token).ConfigureAwait(false);
                    Interlocked.Add(ref _bytesSent, read);
                }
            }
            catch { }
        }

        private async Task PumpWsToTcpAsync(ClientWebSocket ws, NetworkStream ns, CancellationToken token)
        {
            byte[] buf = new byte[65536];
            try
            {
                while (!token.IsCancellationRequested && ws.State == WebSocketState.Open)
                {
                    using (var ms = new MemoryStream())
                    {
                        WebSocketReceiveResult res;
                        do
                        {
                            res = await ws.ReceiveAsync(new ArraySegment<byte>(buf), token).ConfigureAwait(false);
                            if (res.MessageType == WebSocketMessageType.Close) return;
                            if (res.Count > 0) ms.Write(buf, 0, res.Count);
                        }
                        while (!res.EndOfMessage);

                        if (res.MessageType == WebSocketMessageType.Binary)
                        {
                            byte[] data = ms.ToArray();
                            await ns.WriteAsync(data, 0, data.Length, token).ConfigureAwait(false);
                            Interlocked.Add(ref _bytesReceived, data.Length);
                        }
                        else if (res.MessageType == WebSocketMessageType.Text)
                        {
                            string txt = Encoding.UTF8.GetString(ms.ToArray());
                            if (txt.Contains("peer_left")) return;
                        }
                    }
                }
            }
            catch { }
        }

        public void Dispose()
        {
            if (_cts != null)
            {
                try { _cts.Cancel(); } catch { }
                _cts.Dispose();
                _cts = null;
            }
            if (_preconnectedWs != null)
            {
                try { _preconnectedWs.Abort(); _preconnectedWs.Dispose(); } catch { }
                _preconnectedWs = null;
            }
            if (_listener != null)
            {
                try { _listener.Stop(); } catch { }
                _listener = null;
            }
        }
    }
}
