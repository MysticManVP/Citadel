using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Citadel
{
    /// <summary>All FTPS traffic goes through this relay inside Citadel. rclone 1.69 can only check certificates
    /// against Windows' own list, not a pinned one. So rclone talks TLS to 127.0.0.1, and for every control AND
    /// data connection the relay opens its own TLS connection to the server, carrying on only if the certificate
    /// is byte for byte the pinned one or, with no pin, fully trusted by Windows for that name. Only the rclone
    /// process Citadel started may use it.</summary>
    sealed class FtpsRelay : IDisposable
    {
        static readonly Lazy<X509Certificate2> Local = new Lazy<X509Certificate2>(MakeLocalCert);
        readonly string _host; readonly int _port; readonly bool _explicit; readonly byte[] _pin; readonly SslProtocols _tls;
        readonly TcpListener _listener;
        readonly CancellationTokenSource _stop = new CancellationTokenSource();
        volatile int _pid; volatile bool _saysGoodbye;
        public readonly int Port;
        public volatile bool CertificateMismatch;
        /// <summary>Why the server side last failed; rclone itself only sees a dropped connection.</summary>
        public volatile EngineFault LastFault;

        public FtpsRelay(ServerConfig c, byte[] pin, bool tls12)
        {
            _host = c.Host.Trim(); _port = c.Port; _explicit = c.Protocol == Protocol.FtpsExplicit; _pin = pin;
            _tls = tls12 ? Certs.Tls12 : Certs.Tls12Or13;
            var warm = Local.Value;
            _listener = NewListener();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            EngineTools.Forget(Accept());
        }
        public void Allow(int pid) { _pid = pid; }
        public void Dispose() { _stop.Cancel(); try { _listener.Stop(); } catch (SocketException) { } }

        static TcpListener NewListener()
        {
            var l = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
            l.Start(64);
            return l;
        }
        /// <summary>A throwaway identity for the loopback hop. Windows' TLS insists on a key file on disk, so after one
        /// handshake has loaded it into Windows' memory, the file is marked to vanish with this process, however it
        /// ends. The warm-up session is kept, because it keeps the loaded key alive.</summary>
        static X509Certificate2 MakeLocalCert()
        {
            X509Certificate2 cert;
            using (var rsa = RSA.Create(2048))
            {
                var q = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                using (var c = q.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1)))
                {
                    string pw = EngineTools.RandomHex(16);
                    cert = new X509Certificate2(c.Export(X509ContentType.Pfx, pw), pw, X509KeyStorageFlags.UserKeySet);
                }
            }
            var l = NewListener();
            try
            {
                var a = new TcpClient(); a.Connect(IPAddress.Loopback, ((IPEndPoint)l.LocalEndpoint).Port);
                var b = l.AcceptTcpClient();
                var server = new SslStream(b.GetStream(), false); var client = new SslStream(a.GetStream(), false, (o, x, y, z) => true);
                var t = server.AuthenticateAsServerAsync(cert, false, Certs.Tls12, false);
                client.AuthenticateAsClient("localhost", null, Certs.Tls12, false);
                if (!t.Wait(10000)) throw new IOException();
                Warm = new object[] { a, b, server, client };
            }
            finally { l.Stop(); }
            string file = null, crypto = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Crypto");
            using (var k = cert.GetRSAPrivateKey())
            {
                var cng = k as RSACng; var csp = k as RSACryptoServiceProvider;
                if (cng != null) file = Path.Combine(crypto, "Keys", cng.Key.UniqueName);
                else if (csp != null) file = Path.Combine(crypto, "RSA", System.Security.Principal.WindowsIdentity.GetCurrent().User.Value, csp.CspKeyContainerInfo.UniqueKeyContainerName);
            }
            if (file != null && File.Exists(file)) KeyFile = CreateFileW(file, 0x10000, 7, IntPtr.Zero, 3, 0x04000000, IntPtr.Zero); // DELETE, delete on close
            return cert;
        }
        static object Warm; static Microsoft.Win32.SafeHandles.SafeFileHandle KeyFile;
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string p, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr t);

        async Task Accept()
        {
            while (!_stop.IsCancellationRequested)
            {
                TcpClient c;
                try { c = await _listener.AcceptTcpClientAsync().ConfigureAwait(false); }
                catch (Exception) { return; }
                EngineTools.Forget(Control(c));
            }
        }

        async Task<SslStream> Upstream(TcpClient t, Stream s)
        {
            bool bad = false;
            var ssl = new SslStream(s, false, (o, cert, chain, err) =>
            {
                bool ok = cert != null && (_pin != null ? Certs.Same(cert.GetRawCertData(), _pin) : err == SslPolicyErrors.None);
                if (!ok) bad = true;
                return ok;
            });
            using (new Timer(_ => t.Close(), null, 15000, Timeout.Infinite)) // a server that falls silent here
            {
                try { await ssl.AuthenticateAsClientAsync(_host, null, _tls, false).ConfigureAwait(false); return ssl; }
                catch (Exception)
                {
                    if (bad) CertificateMismatch = true;
                    ssl.Dispose();
                    throw;
                }
            }
        }
        async Task<SslStream> Downstream(TcpClient t, RecordWatch wire = null)
        {
            t.NoDelay = true;
            if (!await FromOurProcess(t).ConfigureAwait(false)) throw new UnauthorizedAccessException();
            var ssl = new SslStream(wire ?? new RecordWatch(t.GetStream()), false);
            try { await ssl.AuthenticateAsServerAsync(Local.Value, false, Certs.Tls12, false).ConfigureAwait(false); return ssl; }
            catch (Exception) { ssl.Dispose(); throw; }
        }

        /// <summary>One signed-in connection to the server. If it is lost while nothing was going on, a new one takes
        /// its place and rclone never notices.</summary>
        sealed class Link { public TcpClient Sock; public Stream S; public LineReader Replies; public IPAddress Ip; }

        /// <summary>Servers allow only so many connections at once. When this one says so, a connection of ours that
        /// is not doing anything makes room (it signs in again when needed), or the new one waits its turn.</summary>
        async Task<Link> OpenPatiently(Action<TcpClient> opened, CancellationToken tok)
        {
            for (var sw = Stopwatch.StartNew(); ;)
            {
                try { return await OpenLink(opened, tok).ConfigureAwait(false); }
                catch (EngineFault f) { if (f.Kind != Fault.Busy || sw.ElapsedMilliseconds > 15000) throw; }
                _makeRoom.TrySetResult(true);
                await Task.Delay(700, tok).ConfigureAwait(false);
            }
        }
        static TaskCompletionSource<bool> NewRequest() { return new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously); }
        TaskCompletionSource<bool> _makeRoom = NewRequest();
        const int SpareAfterMs = 1000;

        async Task<Link> OpenLink(Action<TcpClient> opened, CancellationToken tok)
        {
            try
            {
                var t = await EngineTools.Dial(_host, _port, 8000, tok).ConfigureAwait(false);
                opened(t);
                if (_explicit) await Certs.StartTls(t.GetStream(), tok).ConfigureAwait(false);
                var s = await Upstream(t, new RecordWatch(t.GetStream())).ConfigureAwait(false);
                LastFault = null;
                return new Link { Sock = t, S = s, Replies = new LineReader(s), Ip = ((IPEndPoint)t.Client.RemoteEndPoint).Address };
            }
            catch (EngineFault f) { LastFault = f; throw; }
            catch (Exception e) { if (!CertificateMismatch) LastFault = EngineErrors.FromSocket(e); throw; }
        }

        async Task Control(TcpClient client)
        {
            TcpClient server = null;
            using (var end = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token))
            using (client)
            using (end.Token.Register(() => { client.Close(); var s = server; if (s != null) s.Close(); }))
            using (var setup = new Timer(_ => { try { end.Cancel(); } catch (ObjectDisposedException) { } }, null, 30000, Timeout.Infinite))
            {
                try
                {
                    var down = await Downstream(client).ConfigureAwait(false);
                    Action<TcpClient> opened = t => { var old = server; server = t; if (old != null) old.Close(); if (end.IsCancellationRequested) t.Close(); };
                    var link = await OpenPatiently(opened, end.Token).ConfigureAwait(false);
                    setup.Change(Timeout.Infinite, Timeout.Infinite);
                    if (_explicit) await Send(down, "220 Ready", end.Token).ConfigureAwait(false); // the real greeting came before TLS
                    await Converse(down, link, opened, end.Token).ConfigureAwait(false);
                }
                catch (Exception) { }
                finally { if (server != null) server.Close(); }
            }
        }
        static Task Send(Stream s, string line, CancellationToken tok)
        { var b = Encoding.UTF8.GetBytes(line + "\r\n"); return s.WriteAsync(b, 0, b.Length, tok); }

        /// <summary>The state one control connection shares with its data connection.</summary>
        sealed class Talk { public volatile bool ReadCutShort, Upload, Download; }

        /// <summary>FTP is strictly command, then reply, so one loop serves both directions. That matters: .NET's
        /// SslStream can corrupt memory when a stream is read, written and shut down at the same time.</summary>
        async Task Converse(Stream client, Link link, Action<TcpClient> opened, CancellationToken tok)
        {
            var talk = new Talk(); var commands = new LineReader(client);
            var login = new List<KeyValuePair<string, byte[]>>(); // what it takes to sign in again
            if (!_explicit) await Reply(link, client, talk, Patience, tok).ConfigureAwait(false); // greeting
            string last = ""; var quiet = Stopwatch.StartNew();
            while (true)
            {
                var next = commands.Next(tok);
                // rclone keeps connections for later. Servers and routers drop silent ones, so say something now and then.
                bool midway = login.Count == 0 || last == "REST" || last == "RNFR" || last == "EPSV" || last == "PASV"; // the server is waiting for the rest
                if (link != null && !midway) await Task.WhenAny(next, Task.Delay(SpareAfterMs, tok)).ConfigureAwait(false);
                while (link != null && !next.IsCompleted)
                {
                    var room = Volatile.Read(ref _makeRoom); var pause = Task.Delay(KeepAliveMs, tok);
                    var first = midway ? await Task.WhenAny(next, pause).ConfigureAwait(false) : await Task.WhenAny(next, pause, room.Task).ConfigureAwait(false);
                    if (first == next) break;
                    if (first == pause) { if (!await Alive(link, tok).ConfigureAwait(false)) { link.Sock.Close(); link = null; } }
                    else if (Interlocked.CompareExchange(ref _makeRoom, NewRequest(), room) == room)
                    {
                        try { await Send(link.S, "QUIT", tok).ConfigureAwait(false); await ReadReply(link.Replies, 3000, tok).ConfigureAwait(false); } catch (Exception) { tok.ThrowIfCancellationRequested(); }
                        link.Sock.Close(); link = null;
                    }
                }
                byte[] c = await next.ConfigureAwait(false);
                if (c == null) return;
                // Something to read before anything was asked: the server has hung up, or is about to.
                if (link != null && quiet.ElapsedMilliseconds > 2000 && Pending(link) && !await Alive(link, tok).ConfigureAwait(false)) { link.Sock.Close(); link = null; }
                string verb = Encoding.ASCII.GetString(c, 0, Math.Min(5, c.Length)).ToUpperInvariant().TrimEnd('\r', '\n', ' ');
                if (link == null)
                {
                    if (verb == "QUIT") { await Send(client, "221 Bye", tok).ConfigureAwait(false); return; }
                    if (last == "REST" || last == "RNFR" || last == "EPSV" || last == "PASV") return; // belongs to what was lost
                    link = await SignInAgain(login, opened, tok).ConfigureAwait(false);
                }
                if (verb == "USER") login.Clear();
                if (verb == "USER" || verb == "PASS" || verb == "TYPE" || verb == "OPTS" || verb == "PBSZ" || verb == "PROT")
                { login.RemoveAll(x => x.Key == verb); login.Add(new KeyValuePair<string, byte[]>(verb, c)); }
                talk.Upload = verb == "STOR" || verb == "APPE" || verb == "STOU";
                talk.Download = verb == "RETR" || verb == "LIST" || verb == "MLSD" || verb == "NLST";
                await link.S.WriteAsync(c, 0, c.Length, tok).ConfigureAwait(false);
                // 1xx means the real answer comes when the transfer is over, which can take any time.
                int patience = Patience;
                while (await Reply(link, client, talk, patience, tok).ConfigureAwait(false) == '1') patience = Timeout.Infinite;
                last = verb; quiet.Restart();
            }
        }
        const int Patience = 30000, KeepAliveMs = 20000;
        static bool Pending(Link l) { try { return l.Sock.Client.Poll(0, SelectMode.SelectRead); } catch (Exception) { return true; } }
        static async Task<bool> Alive(Link l, CancellationToken tok)
        {
            try
            {
                await Send(l.S, "NOOP", tok).ConfigureAwait(false);
                string code = (await ReadReply(l.Replies, 10000, tok).ConfigureAwait(false)).Key;
                return code != "421" && !Pending(l);
            }
            catch (Exception) { tok.ThrowIfCancellationRequested(); return false; }
        }
        /// <summary>Same checks of the server's certificate as the first time, then the same sign-in.</summary>
        async Task<Link> SignInAgain(List<KeyValuePair<string, byte[]>> login, Action<TcpClient> opened, CancellationToken tok)
        {
            var l = await OpenPatiently(opened, tok).ConfigureAwait(false);
            if (!_explicit) await ReadReply(l.Replies, Patience, tok).ConfigureAwait(false); // greeting
            foreach (var c in login)
            {
                await l.S.WriteAsync(c.Value, 0, c.Value.Length, tok).ConfigureAwait(false);
                char r = (await ReadReply(l.Replies, Patience, tok).ConfigureAwait(false)).Key[0];
                if ((c.Key == "USER" || c.Key == "PASS" || c.Key == "PROT") && r != '2' && r != '3') throw new IOException();
            }
            return l;
        }
        /// <summary>One whole reply, however many lines it has: its code, and its lines.</summary>
        static async Task<KeyValuePair<string, List<byte[]>>> ReadReply(LineReader from, int ms, CancellationToken tok)
        {
            var lines = new List<byte[]>(); string code = null; int size = 0;
            while (true)
            {
                var next = from.Next(tok);
                if (ms != Timeout.Infinite)
                    using (var stop = CancellationTokenSource.CreateLinkedTokenSource(tok))
                    {
                        if (await Task.WhenAny(next, Task.Delay(ms, stop.Token)).ConfigureAwait(false) != next) { EngineTools.Forget(next); throw new TimeoutException(); }
                        stop.Cancel();
                    }
                byte[] l = await next.ConfigureAwait(false);
                if (l == null || (size += l.Length) > 1 << 20) throw new EndOfStreamException();
                lines.Add(l);
                string head = Encoding.ASCII.GetString(l, 0, Math.Min(4, l.Length));
                bool end = code == null ? !(head.Length == 4 && head[3] == '-') : head == code + " ";
                if (code == null) { if (head.Length < 3) throw new InvalidDataException(); code = head.Substring(0, 3); }
                if (end) return new KeyValuePair<string, List<byte[]>>(code, lines);
            }
        }
        /// <summary>Passes on one reply. Returns the first digit of its code.</summary>
        async Task<char> Reply(Link link, Stream to, Talk talk, int ms, CancellationToken tok)
        {
            var r = await ReadReply(link.Replies, ms, tok).ConfigureAwait(false);
            string code = r.Key; var lines = r.Value; int end = lines.Count - 1;
            if (code == "227" || code == "229")
                lines[end] = Encoding.ASCII.GetBytes(Passive(Encoding.ASCII.GetString(lines[end]).TrimEnd('\r', '\n'), link.Ip, talk) + "\r\n");
            else if (code[0] != '1' && talk.ReadCutShort)
            {
                // rclone stopped reading early on purpose (a seek). Most servers answer 426. On nearly any
                // other code rclone 1.69 keeps reusing a dead connection until it is restarted.
                talk.ReadCutShort = false;
                if (talk.Download && (code[0] == '4' || code[0] == '5')) lines[end] = Encoding.ASCII.GetBytes("426 Transfer aborted\r\n");
            }
            var o = new MemoryStream(); foreach (var l in lines) o.Write(l, 0, l.Length);
            await to.WriteAsync(o.GetBuffer(), 0, (int)o.Length, tok).ConfigureAwait(false);
            return code[0];
        }
        sealed class LineReader
        {
            readonly Stream _s; readonly byte[] _b = new byte[8192]; int _at, _have;
            public LineReader(Stream s) { _s = s; }
            /// <summary>A line including its line feed, or null at the end.</summary>
            public async Task<byte[]> Next(CancellationToken tok)
            {
                var line = new MemoryStream();
                while (true)
                {
                    if (_at == _have) { _at = 0; _have = await _s.ReadAsync(_b, 0, _b.Length, tok).ConfigureAwait(false); if (_have == 0) return null; }
                    int e = Array.IndexOf(_b, (byte)10, _at, _have - _at), n = (e < 0 ? _have : e + 1) - _at;
                    line.Write(_b, _at, n); _at += n;
                    if (e >= 0) return line.ToArray();
                    if (line.Length > 65536) throw new InvalidDataException();
                }
            }
        }
        /// <summary>Points the coming data connection at us. The address inside a 227 reply is ignored: data only
        /// ever goes to the machine whose certificate was checked.</summary>
        string Passive(string line, IPAddress ip, Talk talk)
        {
            int port;
            var m = Regex.Match(line, @"^229 .*\((.)\1\1(\d{1,5})\1\)");
            bool ext = m.Success;
            if (ext) port = int.Parse(m.Groups[2].Value);
            else
            {
                m = Regex.Match(line, @"^227 .*?(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3})");
                if (!m.Success) return line;
                port = int.Parse(m.Groups[5].Value) * 256 + int.Parse(m.Groups[6].Value);
            }
            var l = NewListener();
            int local = ((IPEndPoint)l.LocalEndpoint).Port;
            EngineTools.Forget(Data(l, ip, port, talk));
            return ext ? "229 Entering Extended Passive Mode (|||" + local + "|)" : "227 Entering Passive Mode (127,0,0,1," + (local >> 8) + "," + (local & 255) + ")";
        }

        async Task Data(TcpListener l, IPAddress ip, int port, Talk talk)
        {
            TcpClient client = null, server = null;
            using (_stop.Token.Register(() => { try { l.Stop(); } catch (Exception) { } var a = client; if (a != null) a.Close(); var b = server; if (b != null) b.Close(); }))
            {
                try
                {
                    var acc = l.AcceptTcpClientAsync();
                    if (await Task.WhenAny(acc, Task.Delay(60000, _stop.Token)).ConfigureAwait(false) != acc) { l.Stop(); EngineTools.Forget(acc); return; }
                    client = await acc.ConfigureAwait(false);
                    l.Stop();
                    var near = new RecordWatch(client.GetStream()); var dt = Downstream(client, near);
                    server = await EngineTools.Dial(ip.ToString(), port, 8000, _stop.Token).ConfigureAwait(false);
                    var wire = new RecordWatch(server.GetStream());
                    var ut = Upstream(server, wire);
                    try { await Task.WhenAll(dt, ut).ConfigureAwait(false); }
                    catch (Exception) { if (dt.IsFaulted) talk.ReadCutShort = true; Abort(client); Abort(server); EngineTools.Forget(dt); EngineTools.Forget(ut); return; }
                    var down = dt.Result; var up = ut.Result;
                    talk.ReadCutShort = false;
                    // Both TLS sessions exist only once the transfer command was sent, so the direction is known.
                    if (talk.Upload) await Copy(down, up, client, server, false, wire, null, null).ConfigureAwait(false);
                    else await Copy(up, down, server, client, true, near, () => talk.ReadCutShort = true, () =>
                    {
                        // A TLS stream should end with a goodbye; without one the data may have been cut off. Some
                        // servers never say it. From one that has ever done so, a missing goodbye is an error. For
                        // the others the server's 226 and rclone's check of the file size have to decide.
                        if (wire.SaidGoodbye) { _saysGoodbye = true; return true; }
                        return !_saysGoodbye;
                    }).ConfigureAwait(false);
                }
                catch (Exception) { }
                finally { try { l.Stop(); } catch (Exception) { } if (client != null) client.Close(); if (server != null) server.Close(); }
            }
        }
        /// <summary>One way only. A clean end is passed on as a clean end; anything else becomes a reset, so that a
        /// broken transfer can never look like a complete file to either side.</summary>
        static async Task Copy(SslStream from, SslStream to, TcpClient fromSock, TcpClient toSock, bool fromServer, RecordWatch toWire, Action readerLeft, Func<bool> complete)
        {
            // Only waiting for the server counts as stuck. rclone may pause for as long as it likes: a paused film does.
            long since = 0;
            using (new Timer(_ => { long t = Interlocked.Read(ref since); if (t != 0 && Environment.TickCount - (int)t > Patience) { Abort(toSock); Abort(fromSock); } }, null, 5000, 5000))
                await CopyWatched(from, to, fromSock, toSock, toWire, readerLeft, complete, (server, on) => { if (server == fromServer) Interlocked.Exchange(ref since, on ? (long)(Environment.TickCount | 1) : 0); }).ConfigureAwait(false);
        }
        static async Task CopyWatched(SslStream from, SslStream to, TcpClient fromSock, TcpClient toSock, RecordWatch toWire, Action readerLeft, Func<bool> complete, Action<bool, bool> waiting)
        {
            // Read ahead of the writer so a long round trip on one side does not idle the other.
            var b = new[] { new byte[262144], new byte[262144] }; int w = 0;
            Task write = Task.FromResult(0);
            try
            {
                while (true)
                {
                    waiting(true, true); int n = await from.ReadAsync(b[w], 0, b[w].Length).ConfigureAwait(false);
                    // While the last write is still going, gather more instead of waiting for it.
                    int more; while (n > 0 && !write.IsCompleted && b[w].Length - n >= 16384 && (more = await from.ReadAsync(b[w], n, b[w].Length - n).ConfigureAwait(false)) > 0) n += more;
                    waiting(true, false); waiting(false, true);
                    try { await write.ConfigureAwait(false); } catch (Exception) { if (readerLeft != null) readerLeft(); throw; }
                    waiting(false, false);
                    if (n == 0) { if (complete != null && !complete()) throw new EndOfStreamException(); break; }
                    // The receiving side never sends anything, so if it does it is saying goodbye.
                    if (readerLeft != null && toSock.Client.Poll(0, SelectMode.SelectRead)) { readerLeft(); throw new IOException(); }
                    var full = b[w]; write = Task.Run(() => to.WriteAsync(full, 0, n)); w ^= 1; // encrypts while this loop decrypts the next part
                }
                var raw = toSock.GetStream(); // not available any more after the half-close
                try { await to.ShutdownAsync().ConfigureAwait(false); await toWire.Drain().ConfigureAwait(false); } catch (Exception) { if (readerLeft != null) readerLeft(); throw; }
                toSock.Client.Shutdown(SocketShutdown.Send);
                // Wait for the other side to close, throwing away whatever it still sends (TLS 1.3 servers send
                // session tickets). Closing with something unread would reset the connection and could cut off
                // the end of what was just sent.
                var limit = Task.Delay(30000); int left;
                do
                {
                    var rd = raw.ReadAsync(b[0], 0, b[0].Length);
                    if (await Task.WhenAny(rd, limit).ConfigureAwait(false) != rd) { EngineTools.Forget(rd); break; }
                    try { left = await rd.ConfigureAwait(false); } catch (IOException) { break; } // it closed abruptly, after taking everything
                } while (left > 0);
            }
            catch (Exception)
            {
                EngineTools.Forget(write);
                Abort(toSock); Abort(fromSock);
                try { await write.ConfigureAwait(false); } catch (Exception) { }
            }
        }
        /// <summary>Passes bytes through and follows TLS record boundaries, to see whether the last record was a close
        /// notice. .NET reports both a proper and a missing goodbye simply as the end.</summary>
        sealed class RecordWatch : Stream
        {
            readonly NetworkStream _s; readonly byte[] _h = new byte[5]; int _hn, _left, _type, _len;
            public RecordWatch(NetworkStream s) { _s = s; }
            // In TLS 1.3 the type is encrypted, but an alert is always 2 + 1 + 16 bytes long.
            public bool SaidGoodbye { get { return _hn == 0 && _left == 0 && (_type == 21 || (_type == 23 && _len == 19)); } }
            void Track(byte[] b, int at, int n)
            {
                while (n > 0)
                {
                    if (_left > 0) { int k = Math.Min(n, _left); _left -= k; at += k; n -= k; continue; }
                    _h[_hn++] = b[at++]; n--;
                    if (_hn == 5) { _hn = 0; _type = _h[0]; _len = _left = (_h[3] << 8) | _h[4]; }
                }
            }
            // SslStream asks for every 5-byte header and every body separately; reading ahead saves most of the calls.
            readonly byte[] _b = new byte[131072]; int _at, _have;
            int Take(byte[] b, int o, int c)
            {
                int n = Math.Min(c, _have - _at);
                Buffer.BlockCopy(_b, _at, b, o, n); Track(_b, _at, n); _at += n;
                return n;
            }
            public override int Read(byte[] b, int o, int c)
            {
                if (_at == _have) { _at = 0; _have = 0; _have = _s.Read(_b, 0, _b.Length); }
                return Take(b, o, c);
            }
            sealed class Result : IAsyncResult
            {
                public int Count; public Exception Error; public AsyncCallback Callback; public object AsyncState { get; set; } public bool CompletedSynchronously { get; set; }
                readonly ManualResetEventSlim _done = new ManualResetEventSlim();
                public bool IsCompleted { get { return _done.IsSet; } }
                public WaitHandle AsyncWaitHandle { get { return _done.WaitHandle; } }
                public void Set() { _done.Set(); }
                public void Wait() { _done.Wait(); }
            }
            public override IAsyncResult BeginRead(byte[] b, int o, int c, AsyncCallback cb, object st)
            {
                var r = new Result { AsyncState = st };
                if (_at < _have || c == 0) { r.Count = Take(b, o, c); r.CompletedSynchronously = true; r.Set(); if (cb != null) cb(r); return r; }
                _at = _have = 0;
                _s.BeginRead(_b, 0, _b.Length, x =>
                {
                    try { _have = _s.EndRead(x); r.Count = Take(b, o, c); } catch (Exception e) { r.Error = e; }
                    r.Set(); if (cb != null) cb(r);
                }, null);
                return r;
            }
            public override int EndRead(IAsyncResult a) { var r = (Result)a; r.Wait(); if (r.Error != null) throw new IOException("", r.Error); return r.Count; }
            // It also sends every 16 KiB record on its own. Gathering them while the socket is busy costs no delay.
            readonly object _wl = new object(); byte[] _gather = new byte[262144], _sending = new byte[262144]; int _gathered; bool _busy;
            Exception _failed; Result _waiting; byte[] _wb; int _wo, _wc; TaskCompletionSource<bool> _drained;
            public override IAsyncResult BeginWrite(byte[] b, int o, int c, AsyncCallback cb, object st)
            {
                var r = new Result { AsyncState = st, Callback = cb };
                lock (_wl)
                {
                    if (_failed != null) r.Error = _failed;
                    else if (c > _gather.Length) r.Error = new InvalidOperationException();
                    else if (_gathered + c > _gather.Length) { _waiting = r; _wb = b; _wo = o; _wc = c; return r; }
                    else { Buffer.BlockCopy(b, o, _gather, _gathered, c); _gathered += c; if (!_busy) { _busy = true; EngineTools.Forget(Send()); } }
                }
                r.CompletedSynchronously = true; r.Set(); if (cb != null) cb(r);
                return r;
            }
            async Task Send()
            {
                while (true)
                {
                    int n; Result freed = null;
                    lock (_wl)
                    {
                        if (_gathered == 0 || _failed != null)
                        {
                            _busy = false; freed = _waiting; _waiting = null; if (freed != null) freed.Error = _failed;
                            if (_drained != null) { _drained.TrySetResult(true); _drained = null; }
                            n = 0;
                        }
                        else
                        {
                            var t = _gather; _gather = _sending; _sending = t; n = _gathered; _gathered = 0;
                            if (_waiting != null) { Buffer.BlockCopy(_wb, _wo, _gather, 0, _wc); _gathered = _wc; _wb = null; freed = _waiting; _waiting = null; }
                        }
                    }
                    if (freed != null) { var f = freed; f.Set(); if (f.Callback != null) EngineTools.Forget(Task.Run(() => f.Callback(f))); }
                    if (n == 0) return;
                    try { await _s.WriteAsync(_sending, 0, n).ConfigureAwait(false); }
                    catch (Exception e) { lock (_wl) _failed = e; }
                }
            }
            /// <summary>Everything handed over so far has gone to the socket, or this throws.</summary>
            public async Task Drain()
            {
                Task t = null;
                lock (_wl) if (_busy) { if (_drained == null) _drained = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously); t = _drained.Task; }
                if (t != null) await t.ConfigureAwait(false);
                lock (_wl) if (_failed != null) throw new IOException("", _failed);
            }
            public override void EndWrite(IAsyncResult a) { var r = (Result)a; r.Wait(); if (r.Error != null) throw new IOException("", r.Error); }
            public override void Write(byte[] b, int o, int c) { EndWrite(BeginWrite(b, o, c, null, null)); }
            public override void Flush() { }
            public override bool CanRead { get { return true; } }
            public override bool CanWrite { get { return true; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanTimeout { get { return true; } }
            public override int ReadTimeout { get { return _s.ReadTimeout; } set { _s.ReadTimeout = value; } }
            public override int WriteTimeout { get { return _s.WriteTimeout; } set { _s.WriteTimeout = value; } }
            public override long Length { get { throw new NotSupportedException(); } }
            public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
            public override long Seek(long o, SeekOrigin w) { throw new NotSupportedException(); }
            public override void SetLength(long v) { throw new NotSupportedException(); }
            protected override void Dispose(bool d) { if (d) _s.Dispose(); base.Dispose(d); }
        }
        static void Abort(TcpClient c) { try { c.LingerState = new LingerOption(true, 0); } catch (Exception) { } try { c.Close(); } catch (Exception) { } }

        // ---- only our own rclone may connect ----
        [DllImport("iphlpapi.dll")] static extern int GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int family, int cls, int reserved);
        async Task<bool> FromOurProcess(TcpClient c)
        {
            var peer = (IPEndPoint)c.Client.RemoteEndPoint; int here = ((IPEndPoint)c.Client.LocalEndPoint).Port;
            for (int i = 0; i < 40; i++) // the pid is recorded a moment after the process starts
            {
                int want = _pid;
                if (want != 0) return Owner(peer.Port, here) == want;
                await Task.Delay(50).ConfigureAwait(false);
            }
            return false;
        }
        static int Owner(int localPort, int remotePort)
        {
            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2, 5, 0);
            for (int attempt = 0; attempt < 5; attempt++)
            {
                size += 4096;
                IntPtr p = Marshal.AllocHGlobal(size);
                try
                {
                    if (GetExtendedTcpTable(p, ref size, false, 2, 5, 0) != 0) continue;
                    int n = Marshal.ReadInt32(p);
                    for (int i = 0; i < n; i++)
                    {
                        int o = 4 + i * 24;
                        if (NetPort(Marshal.ReadInt32(p, o + 8)) == localPort && NetPort(Marshal.ReadInt32(p, o + 16)) == remotePort
                            && Marshal.ReadInt32(p, o + 4) == 0x0100007F && Marshal.ReadInt32(p, o + 12) == 0x0100007F)
                            return Marshal.ReadInt32(p, o + 20);
                    }
                    return -1;
                }
                finally { Marshal.FreeHGlobal(p); }
            }
            return -1;
        }
        static int NetPort(int v) { return ((v & 0xFF) << 8) | ((v >> 8) & 0xFF); }
    }
}
