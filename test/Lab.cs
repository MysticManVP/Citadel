// Test-lab infrastructure: kill-on-close job, window watcher, TCP/FTPS proxy, throwaway servers.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace CitadelLab
{
    /// <summary>The lab puts itself in a kill-on-close job, so every descendant (servers, the engine's
    /// rclone) dies with it and can be enumerated by pid.</summary>
    static class Job
    {
        [StructLayout(LayoutKind.Sequential)]
        struct Basic { public long A, B; public uint LimitFlags; public UIntPtr C, D; public uint E; public UIntPtr F; public uint G, H; }
        [StructLayout(LayoutKind.Sequential)]
        struct Extended { public Basic BasicInfo; public long I1, I2, I3, I4, I5, I6; public UIntPtr P1, P2, P3, P4; }
        [DllImport("kernel32.dll")] static extern IntPtr CreateJobObject(IntPtr a, string n);
        [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr h, int cls, ref Extended i, int len);
        [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr h, IntPtr p);
        [DllImport("kernel32.dll")] static extern bool QueryInformationJobObject(IntPtr h, int cls, IntPtr i, int len, IntPtr ret);
        [DllImport("winmm.dll")] public static extern uint timeBeginPeriod(uint ms);
        static IntPtr handle;

        public static void Enter()
        {
            handle = CreateJobObject(IntPtr.Zero, null);
            var e = new Extended();
            e.BasicInfo.LimitFlags = 0x2000; // KILL_ON_JOB_CLOSE
            if (!SetInformationJobObject(handle, 9, ref e, Marshal.SizeOf(typeof(Extended))) ||
                !AssignProcessToJobObject(handle, Process.GetCurrentProcess().Handle))
                throw new Exception("could not create the kill-on-close job object");
        }

        /// <summary>Pids of all live processes in the job.</summary>
        public static List<int> Pids()
        {
            int len = 8 + IntPtr.Size * 1024;
            IntPtr buf = Marshal.AllocHGlobal(len);
            try
            {
                var list = new List<int>();
                if (!QueryInformationJobObject(handle, 3, buf, len, IntPtr.Zero)) return list;
                int n = Marshal.ReadInt32(buf, 4);
                for (int i = 0; i < n; i++) list.Add((int)Marshal.ReadIntPtr(buf, 8 + i * IntPtr.Size).ToInt64());
                return list;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
    }

    /// <summary>Records console windows that become visible during the run, and during which test.</summary>
    static class Windows
    {
        delegate bool EnumProc(IntPtr h, IntPtr l);
        [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc p, IntPtr l);
        [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
        public static volatile string CurrentTest = "setup";
        /// <summary>Last step a multi-step test completed, for failure reports.</summary>
        public static volatile string LastStage = "";
        public static readonly List<string> Seen = new List<string>();

        static Dictionary<IntPtr, string> Snapshot()
        {
            var d = new Dictionary<IntPtr, string>();
            EnumWindows((h, l) =>
            {
                if (IsWindowVisible(h)) { var s = new StringBuilder(400); GetWindowText(h, s, 400); d[h] = s.ToString(); }
                return true;
            }, IntPtr.Zero);
            return d;
        }

        [DllImport("user32.dll")] static extern int GetWindowThreadProcessId(IntPtr h, out int pid);
        /// <summary>Titles of all top-level windows, visible or not. For searching only; never print them.</summary>
        public static List<KeyValuePair<int, string>> AllTitles()
        {
            var list = new List<KeyValuePair<int, string>>();
            EnumWindows((h, l) =>
            {
                var s = new StringBuilder(600); int pid;
                GetWindowText(h, s, 600); GetWindowThreadProcessId(h, out pid);
                if (s.Length > 0) list.Add(new KeyValuePair<int, string>(pid, s.ToString()));
                return true;
            }, IntPtr.Zero);
            return list;
        }

        public static void Watch()
        {
            var known = new HashSet<IntPtr>(Snapshot().Keys);
            new Thread(() =>
            {
                for (;;)
                {
                    foreach (var kv in Snapshot())
                        if (!known.Contains(kv.Key) && Regex.IsMatch(kv.Value, @"cmd\.exe|sftp-server|sshd|rclone|ssh-keygen|openssl|TestLab", RegexOptions.IgnoreCase))
                        {
                            known.Add(kv.Key);
                            lock (Seen) Seen.Add(CurrentTest + ": window titled '" + kv.Value + "'");
                        }
                    Thread.Sleep(100);
                }
            }) { IsBackground = true }.Start();
        }
    }

    sealed class NetStats { public long Up, Down; public int Connections, PasswordCommands, Cuts; }

    /// <summary>TCP proxy adding delay (queued, so bandwidth is not serialised), black-hole and drop.
    /// In FTPS mode it terminates TLS on the control channel so passive ports can be rewritten through
    /// data relays; it can also present the implicit-only rclone server as an explicit FTPS server.</summary>
    sealed class Proxy : IDisposable
    {
        public volatile int DelayMs;          // each direction
        volatile bool blackhole, refuse;
        public volatile int MaxLogins, Refused; int logins; // explicit FTPS: "421" above this many at once
        public readonly NetStats Stats;
        public readonly int Port;
        readonly TcpListener listener;
        /// <summary>Raw bytes as seen on the wire on the client side, one stream per connection and direction.</summary>
        public volatile bool Capture;
        /// <summary>FTPS data channels: end the stream cleanly after this much TLS application data, with no close_notify.</summary>
        public volatile int CutDownloadAfter, CutUploadAfter;
        readonly List<MemoryStream> wire = new List<MemoryStream>();
        readonly int target;
        readonly Proxy owner;                  // data relays follow the owner's settings
        readonly bool ftps, explicitTls;
        public X509Certificate2 Certificate;
        readonly List<TcpClient> live = new List<TcpClient>();
        readonly Dictionary<int, Proxy> relays = new Dictionary<int, Proxy>();
        static readonly Stopwatch Clock = Stopwatch.StartNew();
        volatile bool stopped;

        public Proxy(int targetPort) : this(targetPort, null, false, false, null) { }
        public Proxy(int targetPort, IPAddress bind) : this(targetPort, null, false, false, null, bind) { }
        public Proxy(int targetPort, Proxy ownerProxy, bool ftpsMode, bool explicitMode, X509Certificate2 c, IPAddress bind = null)
        {
            target = targetPort; owner = ownerProxy; ftps = ftpsMode; explicitTls = explicitMode; Certificate = c;
            Stats = owner == null ? new NetStats() : owner.Stats;
            listener = new TcpListener(bind ?? IPAddress.Loopback, 0);
            listener.Start(100);
            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            Spawn(AcceptLoop);
        }

        Proxy Root { get { return owner ?? this; } }

        public bool Blackhole
        {
            get { return blackhole; }
            set { bool was = blackhole; blackhole = value; if (was && !value) KillAll(); }
        }
        public bool Drop
        {
            get { return refuse; }
            set { refuse = value; if (value) KillAll(); }
        }
        public void Reset() { DelayMs = 0; MaxLogins = 0; CutDownloadAfter = CutUploadAfter = 0; if (blackhole) Blackhole = false; Drop = false; }

        public void KillAll()
        {
            TcpClient[] all;
            lock (live) { all = live.ToArray(); live.Clear(); }
            foreach (var c in all) try { c.Client.Close(0); } catch { }
            Proxy[] r;
            lock (relays) r = new List<Proxy>(relays.Values).ToArray();
            foreach (var p in r) p.KillAll();
        }

        static void Spawn(Action a)
        {
            new Thread(() => { try { a(); } catch { } }, 256 * 1024) { IsBackground = true }.Start();
        }

        void Track(TcpClient c)
        {
            c.NoDelay = true; c.SendBufferSize = 1 << 20; c.ReceiveBufferSize = 1 << 20;
            lock (live) live.Add(c);
        }

        void AcceptLoop()
        {
            while (!stopped)
            {
                TcpClient c = listener.AcceptTcpClient();
                Interlocked.Increment(ref Stats.Connections);
                if (Root.refuse) { c.Client.Close(0); continue; }
                Track(c);
                if (Root.blackhole) continue;   // accepted, never serviced
                Spawn(() => Serve(c));
            }
        }

        void Serve(TcpClient client)
        {
            var server = new TcpClient();
            try
            {
                server.Connect(IPAddress.Loopback, target);
                Track(server);
                Stream near = Root.Capture ? new Tee(client.GetStream(), Root.NewCapture(), Root.NewCapture()) : (Stream)client.GetStream();
                if (owner != null && (owner.CutDownloadAfter > 0 || owner.CutUploadAfter > 0))
                    Relay(client, server, owner.CutUploadAfter > 0 ? new Truncator(near, owner.CutUploadAfter, Stats) : near,
                        owner.CutDownloadAfter > 0 ? new Truncator(server.GetStream(), owner.CutDownloadAfter, Stats) : (Stream)server.GetStream(), null);
                else if (!ftps) Relay(client, server, near, server.GetStream(), null);
                else ServeFtps(client, server, near);
            }
            catch { client.Close(); server.Close(); }
        }

        void ServeFtps(TcpClient client, TcpClient server, Stream down)
        {
            int now = Interlocked.Increment(ref logins);
            try
            {
                if (MaxLogins > 0 && now > MaxLogins) { Refused++; Refuse(client, server, down); Interlocked.Decrement(ref logins); return; }
                StartFtps(client, server, down);
            }
            catch { Interlocked.Decrement(ref logins); throw; }
        }
        static void Refuse(TcpClient client, TcpClient server, Stream down)
        { Send(down, "421 Too many connections from this address\r\n"); client.Client.Shutdown(SocketShutdown.Send); Thread.Sleep(200); client.Close(); server.Close(); }
        void StartFtps(TcpClient client, TcpClient server, Stream down)
        {
            var up = new SslStream(server.GetStream(), false, (a, b, c, d) => true);
            up.AuthenticateAsClient("127.0.0.1", null, SslProtocols.Tls12, false);
            if (explicitTls)
            {
                Send(down, ReadLine(up));                       // greeting in clear
                for (;;)
                {
                    string cmd = ReadLine(down);
                    if (cmd.StartsWith("AUTH ", StringComparison.OrdinalIgnoreCase)) { Send(down, "234 AUTH TLS ok\r\n"); break; }
                    Send(down, "530 Use AUTH TLS first\r\n");
                }
            }
            var tls = new SslStream(down, false);
            tls.AuthenticateAsServer(Certificate, false, SslProtocols.Tls12, false);
            // rclone serve ftp answers 550 to PBSZ/PROT although its data channel is TLS; real servers answer 200.
            Relay(client, server, tls, up, Rewrite, RewriteUp, () => Interlocked.Decrement(ref logins));
        }

        MemoryStream NewCapture() { var m = new MemoryStream(); lock (wire) wire.Add(m); return m; }
        public byte[][] Captured() { lock (wire) return wire.ConvertAll(m => { lock (m) return m.ToArray(); }).ToArray(); }

        byte[] RewriteUp(byte[] data)
        {
            var latin = Encoding.GetEncoding(28591);
            string s = latin.GetString(data);
            if (s.StartsWith("PASS ", StringComparison.OrdinalIgnoreCase)) Interlocked.Increment(ref Stats.PasswordCommands);
            // rclone serve ftp answers 550 to "LIST ." (what rclone's client sends for the root); real servers list it.
            if (s == "LIST .\r\n" || s == "MLSD .\r\n") return latin.GetBytes(s.Substring(0, 5) + "/\r\n");
            if (s.StartsWith("PBSZ ", StringComparison.Ordinal) || s.StartsWith("PROT ", StringComparison.Ordinal)) return latin.GetBytes("NOOP\r\n");
            return data;
        }

        static void Send(Stream s, string text) { var b = Encoding.ASCII.GetBytes(text); s.Write(b, 0, b.Length); s.Flush(); }
        static string ReadLine(Stream s)
        {
            var sb = new StringBuilder();
            for (;;)
            {
                int b = s.ReadByte();
                if (b < 0) throw new EndOfStreamException();
                sb.Append((char)b);
                if (b == '\n') return sb.ToString();
            }
        }

        byte[] Rewrite(byte[] data)
        {
            var latin = Encoding.GetEncoding(28591);
            string s = latin.GetString(data);
            string r = Regex.Replace(s, @"(?m)^229 ([^\r\n]*)\(\|\|\|(\d+)\|\)",
                m => "229 " + m.Groups[1].Value + "(|||" + RelayPort(int.Parse(m.Groups[2].Value)) + "|)");
            r = Regex.Replace(r, @"(?m)^227 ([^\r\n]*)\(\d+,\d+,\d+,\d+,(\d+),(\d+)\)", m =>
            {
                int p = RelayPort(int.Parse(m.Groups[2].Value) * 256 + int.Parse(m.Groups[3].Value));
                return "227 " + m.Groups[1].Value + "(127,0,0,1," + (p >> 8) + "," + (p & 255) + ")";
            });
            return r == s ? data : latin.GetBytes(r);
        }

        public static volatile bool PassiveOnAllInterfaces;
        int RelayPort(int port)
        {
            foreach (var ep in IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners())
                if (ep.Port == port && !IPAddress.IsLoopback(ep.Address)) PassiveOnAllInterfaces = true;
            lock (relays)
            {
                Proxy p;
                if (!relays.TryGetValue(port, out p)) relays[port] = p = new Proxy(port, Root, false, false, null);
                return p.Port;
            }
        }

        sealed class Chunk { public byte[] Data; public double Due; }

        void Relay(TcpClient client, TcpClient server, Stream cs, Stream ss, Func<byte[], byte[]> rewriteDown, Func<byte[], byte[]> rewriteUp = null, Action closed = null)
        {
            int[] open = { 2 };
            Action done = () => { if (Interlocked.Decrement(ref open[0]) == 0) { client.Close(); server.Close(); if (closed != null) closed(); } };
            Pump(cs, ss, server, true, rewriteUp, done);
            Pump(ss, cs, client, false, rewriteDown, done);
        }

        void Pump(Stream from, Stream to, TcpClient toClient, bool upstream, Func<byte[], byte[]> rewrite, Action done)
        {
            var q = new Queue<Chunk>();
            long queued = 0;
            bool dead = false;
            Spawn(() =>
            {
                var buf = new byte[65536];
                try
                {
                    int n;
                    while ((n = from.Read(buf, 0, buf.Length)) > 0)
                    {
                        var d = new byte[n];
                        Buffer.BlockCopy(buf, 0, d, 0, n);
                        if (rewrite != null) d = rewrite(d);
                        lock (q)
                        {
                            while (queued > (32 << 20) && !dead) Monitor.Wait(q);
                            if (dead) return;
                            q.Enqueue(new Chunk { Data = d, Due = Clock.Elapsed.TotalMilliseconds + Root.DelayMs });
                            queued += d.Length;
                            Monitor.PulseAll(q);
                        }
                    }
                }
                catch { }
                finally { lock (q) { q.Enqueue(null); Monitor.PulseAll(q); } }
            });
            Spawn(() =>
            {
                try
                {
                    for (;;)
                    {
                        Chunk c;
                        lock (q) { while (q.Count == 0) Monitor.Wait(q); c = q.Dequeue(); Monitor.PulseAll(q); }
                        if (c == null) break;
                        for (;;)
                        {
                            double wait = c.Due - Clock.Elapsed.TotalMilliseconds;
                            if (Root.blackhole) { if (!toClient.Connected) return; Thread.Sleep(50); }
                            else if (wait > 0.5) Thread.Sleep((int)Math.Ceiling(wait));
                            else break;
                        }
                        to.Write(c.Data, 0, c.Data.Length);
                        to.Flush();
                        lock (q) { queued -= c.Data.Length; Monitor.PulseAll(q); }
                        if (upstream) Interlocked.Add(ref Stats.Up, c.Data.Length); else Interlocked.Add(ref Stats.Down, c.Data.Length);
                    }
                    try { toClient.Client.Shutdown(SocketShutdown.Send); } catch { }
                }
                catch { try { toClient.Client.Close(0); } catch { } }
                finally { lock (q) { dead = true; Monitor.PulseAll(q); } done(); }
            });
        }

        public void Dispose()
        {
            stopped = true;
            try { listener.Stop(); } catch { }
            KillAll();
            lock (relays) foreach (var p in relays.Values) p.Dispose();
        }
    }

    sealed class Tee : Stream
    {
        readonly Stream s; readonly MemoryStream read, written;
        public Tee(Stream inner, MemoryStream r, MemoryStream w) { s = inner; read = r; written = w; }
        static void Keep(MemoryStream m, byte[] b, int o, int n) { lock (m) if (m.Length < (32 << 20)) m.Write(b, o, n); }
        public override int Read(byte[] b, int o, int n) { int got = s.Read(b, o, n); Keep(read, b, o, got); return got; }
        public override void Write(byte[] b, int o, int n) { Keep(written, b, o, n); s.Write(b, o, n); }
        public override void Flush() { s.Flush(); }
        public override bool CanRead { get { return true; } }
        public override bool CanWrite { get { return true; } }
        public override bool CanSeek { get { return false; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override long Seek(long o, SeekOrigin w) { throw new NotSupportedException(); }
        public override void SetLength(long v) { throw new NotSupportedException(); }
    }

    /// <summary>Passes whole TLS records until the limit, then reports end of stream: a cut on a record boundary,
    /// which is the truncation that looks most like success.</summary>
    sealed class Truncator : Stream
    {
        readonly Stream s; readonly long limit; readonly NetStats stats;
        long app; byte[] record; int at; bool ended;
        public Truncator(Stream inner, long after, NetStats st) { s = inner; limit = after; stats = st; }
        bool Fill(byte[] b, int o, int n) { while (n > 0) { int got = s.Read(b, o, n); if (got <= 0) return false; o += got; n -= got; } return true; }
        public override int Read(byte[] b, int o, int n)
        {
            if (record == null || at == record.Length)
            {
                if (ended) return 0;
                if (app >= limit) { ended = true; Interlocked.Increment(ref stats.Cuts); return 0; }
                var head = new byte[5];
                if (!Fill(head, 0, 5)) return 0;
                int len = (head[3] << 8) | head[4];
                record = new byte[5 + len]; at = 0;
                Buffer.BlockCopy(head, 0, record, 0, 5);
                if (!Fill(record, 5, len)) return 0;
                if (head[0] == 23) app += len;
            }
            int take = Math.Min(n, record.Length - at);
            Buffer.BlockCopy(record, at, b, o, take); at += take;
            return take;
        }
        public override void Write(byte[] b, int o, int n) { s.Write(b, o, n); }
        public override void Flush() { s.Flush(); }
        public override bool CanRead { get { return true; } }
        public override bool CanWrite { get { return true; } }
        public override bool CanSeek { get { return false; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override long Seek(long o, SeekOrigin w) { throw new NotSupportedException(); }
        public override void SetLength(long v) { throw new NotSupportedException(); }
    }

    static class Tools
    {
        /// <summary>The ordinary rclone: test servers and comparisons.</summary>
        public static string Rclone = Path.Combine(Environment.SystemDirectory, "rclone.exe");
        public static string SshDir = Path.Combine(Environment.SystemDirectory, "OpenSSH");
        public static string OpenSsl = @"C:\Program Files\Git\usr\bin\openssl.exe";
        /// <summary>Pids of processes the lab itself started (everything else in the job belongs to the engine).</summary>
        public static readonly HashSet<int> LabPids = new HashSet<int>();

        static ProcessStartInfo Info(string exe, string args, Dictionary<string, string> env)
        {
            var psi = new ProcessStartInfo(exe, args)
            { UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true, RedirectStandardOutput = true, RedirectStandardInput = true };
            if (env != null) foreach (var kv in env) psi.EnvironmentVariables[kv.Key] = kv.Value;
            return psi;
        }

        public static Process Start(string exe, string args, Dictionary<string, string> env, string logFile)
        {
            var p = new Process { StartInfo = Info(exe, args, env) };
            var log = TextWriter.Synchronized(new StreamWriter(new FileStream(logFile, FileMode.Append, FileAccess.Write, FileShare.ReadWrite)) { AutoFlush = true });
            DataReceivedEventHandler h = (s, e) => { if (e.Data != null) try { log.WriteLine(e.Data); } catch { } };
            p.OutputDataReceived += h; p.ErrorDataReceived += h;
            // Windows reuses process ids, so one that has ended must be forgotten.
            p.EnableRaisingEvents = true;
            p.Exited += (s, e) => { lock (LabPids) LabPids.Remove(p.Id); };
            p.Start();
            lock (LabPids) if (!p.HasExited) LabPids.Add(p.Id);
            p.BeginOutputReadLine(); p.BeginErrorReadLine();
            p.StandardInput.Close();
            return p;
        }

        /// <summary>Run to completion; returns exit code and combined output.</summary>
        public static int Run(string exe, string args, out string output, Dictionary<string, string> env = null, string stdin = null, int timeoutMs = 600000)
        {
            var sb = new StringBuilder();
            using (var p = new Process { StartInfo = Info(exe, args, env) })
            {
                DataReceivedEventHandler h = (s, e) => { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
                p.OutputDataReceived += h; p.ErrorDataReceived += h;
                p.Start();
                lock (LabPids) LabPids.Add(p.Id);
                p.BeginOutputReadLine(); p.BeginErrorReadLine();
                if (stdin != null) p.StandardInput.Write(stdin);
                p.StandardInput.Close();
                try
                {
                    if (!p.WaitForExit(timeoutMs)) { p.Kill(); output = "timeout: " + sb; return -1; }
                    p.WaitForExit();
                    output = sb.ToString();
                    return p.ExitCode;
                }
                finally { lock (LabPids) LabPids.Remove(p.Id); }
            }
        }

        public static string Obscure(string plain)
        {
            string o;
            if (Run(Rclone, "obscure -", out o, null, plain + "\n") != 0) throw new Exception("rclone obscure failed: " + o);
            return o.Trim();
        }

        public static int FreePort()
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            int p = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return p;
        }

        public static void WaitListening(int port, Process p, string log)
        {
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < 15000)
            {
                if (p.HasExited) break;
                foreach (var ep in IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners())
                    if (ep.Port == port) return;
                Thread.Sleep(50);
            }
            throw new Exception("server did not start listening; log: " + Tail(log, 8));
        }

        public static string Tail(string file, int lines)
        {
            try
            {
                string[] all;
                using (var r = new StreamReader(new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)))
                    all = r.ReadToEnd().Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
                int from = Math.Max(0, all.Length - lines);
                return string.Join(" | ", all, from, all.Length - from).Replace("\r", "");
            }
            catch (Exception e) { return "(no log: " + e.Message + ")"; }
        }

        public static string RandomSecret()
        {
            var b = new byte[18];
            using (var r = new RNGCryptoServiceProvider()) r.GetBytes(b);
            return Convert.ToBase64String(b).Replace('+', 'a').Replace('/', 'b').Replace('=', 'c');
        }
    }

    /// <summary>One throwaway server plus the proxy clients reach it through.</summary>
    abstract class Server : IDisposable
    {
        public string Kind, Dir, Root, Log, User, Password;
        public int ServerPort;
        public Proxy Proxy;
        protected Process Process;
        public int Port { get { return Proxy.Port; } }

        protected void Init(string kind, string baseDir, string user = null, string password = null)
        {
            Kind = kind;
            Dir = Path.Combine(baseDir, "srv-" + kind);
            for (int n = 2; Directory.Exists(Dir); n++) Dir = Path.Combine(baseDir, "srv-" + kind + "-" + n);
            Root = Path.Combine(Dir, "root");
            Log = Path.Combine(Dir, "server.log");
            Directory.CreateDirectory(Root);
            File.WriteAllText(Path.Combine(Dir, "empty.conf"), "");
            User = user ?? "lab";
            Password = password ?? Tools.RandomSecret();
            ServerPort = Tools.FreePort();
        }
        public abstract void Start();
        public void Stop()
        {
            if (Process != null && !Process.HasExited) { Process.Kill(); Process.WaitForExit(5000); }
            Process = null;
            Proxy.KillAll();
        }
        /// <summary>Environment describing this server as the rclone remote "base:" (for the raw baseline).</summary>
        public abstract Dictionary<string, string> RemoteEnv();
        public virtual void Dispose() { try { Stop(); } catch { } if (Proxy != null) Proxy.Dispose(); }
    }

    sealed class SftpServer : Server
    {
        public string HostKey;
        int keyNo;
        public SftpServer(string baseDir, string user = null, string password = null, string authorizedKey = "", IPAddress bind = null)
        {
            Init("sftp", baseDir, user, password);
            File.WriteAllText(Path.Combine(Dir, "authorized_keys"), authorizedKey);   // never the user's ~/.ssh
            NewHostKey();
            Proxy = new Proxy(ServerPort, bind ?? IPAddress.Loopback);
            Start();
        }
        public void NewHostKey()
        {
            HostKey = Path.Combine(Dir, "hostkey" + (++keyNo));
            string o;
            if (Tools.Run(Path.Combine(Tools.SshDir, "ssh-keygen.exe"), "-q -t ed25519 -N \"\" -f \"" + HostKey + "\"", out o) != 0)
                throw new Exception("ssh-keygen failed: " + o);
        }
        public override void Start()
        {
            var env = new Dictionary<string, string> { { "RCLONE_USER", User }, { "RCLONE_PASS", Password } };
            Process = Tools.Start(Tools.Rclone, "serve sftp \"" + Root + "\" --config \"" + Dir + "\\empty.conf\" --addr 127.0.0.1:" + ServerPort +
                " --key \"" + HostKey + "\" --authorized-keys \"" + Dir + "\\authorized_keys\" --dir-cache-time 1s -v", env, Log);
            Tools.WaitListening(ServerPort, Process, Log);
        }
        public override Dictionary<string, string> RemoteEnv()
        {
            return new Dictionary<string, string> {
                { "RCLONE_CONFIG_BASE_TYPE", "sftp" }, { "RCLONE_CONFIG_BASE_HOST", "127.0.0.1" }, { "RCLONE_CONFIG_BASE_PORT", "" + Port },
                { "RCLONE_CONFIG_BASE_USER", User }, { "RCLONE_CONFIG_BASE_PASS", Tools.Obscure(Password) } };
        }
    }

    /// <summary>rclone serve ftp speaks implicit TLS only; explicit FTPS is provided by the proxy.</summary>
    sealed class FtpsServer : Server
    {
        public readonly bool Explicit;
        int certNo;
        public FtpsServer(string baseDir, bool explicitTls, string user = null, string password = null)
        {
            Explicit = explicitTls;
            Init(explicitTls ? "ftps-explicit" : "ftps-implicit", baseDir, user, password);
            Proxy = new Proxy(ServerPort, null, true, Explicit, NewCertificate());
            Start();
        }
        /// <summary>The proxy is what the client sees, so changing its certificate changes "the server's".</summary>
        public X509Certificate2 NewCertificate()
        {
            ++certNo;
            string o, key = Dir + "\\key" + certNo + ".pem", crt = Dir + "\\cert" + certNo + ".pem", pfx = Dir + "\\cert" + certNo + ".pfx";
            var env = new Dictionary<string, string> { { "OPENSSL_CONF", Path.GetFullPath(Path.Combine(Path.GetDirectoryName(Tools.OpenSsl), @"..\ssl\openssl.cnf")) } };
            if (Tools.Run(Tools.OpenSsl, "req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=127.0.0.1 -keyout \"" + key + "\" -out \"" + crt + "\"", out o, env) != 0)
                throw new Exception("openssl req failed: " + o);
            if (Tools.Run(Tools.OpenSsl, "pkcs12 -export -inkey \"" + key + "\" -in \"" + crt + "\" -out \"" + pfx + "\" -passout pass:lab -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1", out o, env) != 0)
                throw new Exception("openssl pkcs12 failed: " + o);
            return new X509Certificate2(pfx, "lab");
        }
        public override void Start()
        {
            // Below 1024, because Windows hands out every port above that to other sockets on this PC. When one of those
            // listened on 127.0.0.1 it silently received the connections meant for this server, and transfers hung.
            int lo = LowPorts(200);
            var env = new Dictionary<string, string> { { "RCLONE_USER", User }, { "RCLONE_PASS", Password } };
            Process = Tools.Start(Tools.Rclone, "serve ftp \"" + Root + "\" --config \"" + Dir + "\\empty.conf\" --addr 127.0.0.1:" + ServerPort +
                " --cert \"" + Dir + "\\cert1.pem\" --key \"" + Dir + "\\key1.pem\" --passive-port " + lo + "-" + (lo + 199) + " --dir-cache-time 1s -v", env, Log);
            Tools.WaitListening(ServerPort, Process, Log);
        }
        static int Top { get { return TestLab.Slot == 2 ? 600 : 1024; } }
        static int Bottom { get { return TestLab.Slot == 1 ? 600 : 100; } }
        static int lastLow = 0;
        /// <summary>Takes turns between blocks, so two servers running together rarely share one (the server
        /// tries another port if they do).</summary>
        static int LowPorts(int count)
        {
            var taken = new HashSet<int>();
            foreach (var ep in IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners()) taken.Add(ep.Port);
            if (lastLow == 0) lastLow = Top;
            for (int pass = 0; pass < 2; pass++)
            {
                for (int from = lastLow - count, n; from >= Bottom; from = n - count)
                {
                    n = from; bool free = true;
                    for (int p = from; p < from + count; p++) if (taken.Contains(p)) { free = false; n = p; break; }
                    if (free) return lastLow = from;
                }
                lastLow = Top;
            }
            throw new Exception("no free block of low ports");
        }
        public override Dictionary<string, string> RemoteEnv()
        {
            return new Dictionary<string, string> {
                { "RCLONE_CONFIG_BASE_TYPE", "ftp" }, { "RCLONE_CONFIG_BASE_HOST", "127.0.0.1" }, { "RCLONE_CONFIG_BASE_PORT", "" + Port },
                { "RCLONE_CONFIG_BASE_USER", User }, { "RCLONE_CONFIG_BASE_PASS", Tools.Obscure(Password) },
                { Explicit ? "RCLONE_CONFIG_BASE_EXPLICIT_TLS" : "RCLONE_CONFIG_BASE_TLS", "true" },
                { "RCLONE_CONFIG_BASE_NO_CHECK_CERTIFICATE", "true" } };
        }
    }

    /// <summary>Per-user Windows OpenSSH sshd: private config, throwaway keys, key-only login, random port.
    /// Does not touch ~/.ssh, the sshd service or ProgramData\ssh.</summary>
    sealed class SshdServer : Server
    {
        public string ClientKey;
        public SshdServer(string baseDir)
        {
            Init("sshd", baseDir);
            User = Environment.UserName;
            Password = "";
            string o, host = Dir + "\\hostkey";
            ClientKey = Dir + "\\clientkey";
            foreach (var k in new[] { host, ClientKey })
                if (Tools.Run(Path.Combine(Tools.SshDir, "ssh-keygen.exe"), "-q -t ed25519 -N \"\" -f \"" + k + "\"", out o) != 0)
                    throw new Exception("ssh-keygen failed: " + o);
            File.Copy(ClientKey + ".pub", Dir + "\\authorized_keys");
            Func<string, string> f = s => "\"" + s.Replace('\\', '/') + "\"";
            File.WriteAllText(Dir + "\\sshd_config",
                "Port " + ServerPort + "\nListenAddress 127.0.0.1\nHostKey " + f(host) + "\nPidFile " + f(Dir + "\\sshd.pid") +
                "\nAuthorizedKeysFile " + f(Dir + "\\authorized_keys") + "\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n" +
                "PubkeyAuthentication yes\nStrictModes no\nSubsystem sftp sftp-server.exe -d " + f(Root) + "\n");
            Proxy = new Proxy(ServerPort);
            Start();
            var args = "-b - -P " + Port + " -F NUL -i \"" + ClientKey + "\" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL \"" + User + "\"@127.0.0.1";
            if (Tools.Run(Path.Combine(Tools.SshDir, "sftp.exe"), args, out o, null, "pwd\nquit\n", 30000) != 0)
                throw new Exception("login probe failed: " + o.Trim() + " / " + Tools.Tail(Log, 5));
        }
        public override void Start()
        {
            Process = Tools.Start(Path.Combine(Tools.SshDir, "sshd.exe"), "-D -e -f \"" + Dir + "\\sshd_config\"", null, Log);
            Tools.WaitListening(ServerPort, Process, Log);
        }
        public override Dictionary<string, string> RemoteEnv()
        {
            return new Dictionary<string, string> {
                { "RCLONE_CONFIG_BASE_TYPE", "sftp" }, { "RCLONE_CONFIG_BASE_HOST", "127.0.0.1" }, { "RCLONE_CONFIG_BASE_PORT", "" + Port },
                { "RCLONE_CONFIG_BASE_USER", User }, { "RCLONE_CONFIG_BASE_KEY_FILE", ClientKey } };
        }
    }
}
