using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace Citadel
{
    enum Fault { None, Network, Busy, Protocol, Auth, HostKey, Certificate, Key, Path, Driver, Letter, Config, Unknown }

    /// <summary>A problem already translated into a sentence that is safe to show.</summary>
    sealed class EngineFault : Exception
    {
        public readonly Fault Kind;
        public EngineFault(Fault kind, string message) : base(message) { Kind = kind; }
        /// <summary>Worth trying again without the user changing anything. Protocol (something answers, but not as
        /// this kind of server) counts only once the connection has worked: before that, a setting is wrong.</summary>
        public bool Transient { get { return Kind == Fault.Protocol || Kind == Fault.Network || Kind == Fault.Busy || Kind == Fault.Unknown; } }
    }

    static class EngineErrors
    {
        static bool Has(string s, string pattern) { return Regex.IsMatch(s, pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant); }

        /// <summary>Classifies rclone's error text. The text itself never leaves this method.</summary>
        public static Fault Classify(string s)
        {
            if (string.IsNullOrEmpty(s)) return Fault.None;
            // "date time ERROR : name: reason" - drop the name, or a file called "too many users" would look like a fault.
            s = Regex.Replace(s, @"(?m)^\S+ \S+ ERROR : .*?: ", ": ");
            if (Has(s, @"cannot find winfsp|winfsp.*not (found|installed)")) return Fault.Driver;
            if (Has(s, @"mountpoint path already exists|mount point in use")) return Fault.Letter;
            if (Has(s, @"knownhosts:|no common algorithm for host key|host key mismatch")) return Fault.HostKey;
            if (Has(s, @"x509:|failed to verify certificate")) return Fault.Certificate;
            if (Has(s, @"too many (connections|users|logins|clients)|maximum number|connection limit|max(imum)? (clients|connections)|(^|: )421 ")) return Fault.Busy;
            if (Has(s, @"failed to parse private key|failed to read private key|couldn't decrypt|decryption password incorrect|passphrase protected|no key found")) return Fault.Key;
            if (Has(s, @"unable to authenticate|too many authentication failures|(^|: )530 |login incorrect|not logged in")) return Fault.Auth;
            if (Has(s, @"no such host|dial tcp|i/o timeout|connection (refused|reset|timed out|was aborted)|actively refused|forcibly closed|handshake failed|unreachable|did not properly respond|network name is no longer|wsa(recv|send)|socks connect|\bEOF\b|broken pipe|connection lost|closed (ssh )?connection|closed network connection")) return Fault.Network;
            return Fault.None;
        }

        public static EngineFault Describe(Fault kind, string raw, ServerConfig c)
        {
            string s = raw ?? "";
            switch (kind)
            {
                case Fault.Driver: return New(kind, "The drive component (WinFsp) is missing. Reinstall it from Citadel's settings.");
                case Fault.Letter: return New(kind, "That drive letter is already in use. Pick another one.");
                case Fault.HostKey: return New(kind, "This server's identity has changed since you trusted it. Citadel did not log in. If you were not expecting this, contact the server's owner before going on.");
                case Fault.Certificate: return New(kind, "The server's certificate is not trusted, or was issued for a different name. Citadel did not log in.");
                case Fault.Busy: return New(kind, "The server says it has too many connections open. Citadel will try again with fewer.");
                case Fault.Key: return New(kind, "The key file could not be opened. Check the file and its passphrase.");
                case Fault.Auth: return New(kind, c.Protocol == Protocol.Sftp && c.Auth == AuthKind.KeyFile
                    ? "The server did not accept this user name and key file."
                    : "Wrong user name or password.");
                case Fault.Path: return New(kind, "The folder on the server was not found, or you do not have access to it.");
                case Fault.Network:
                    if (Has(s, "no such host")) return New(kind, "Server not found. Check the address and your internet connection.");
                    if (Has(s, "refused")) return New(kind, "The server refused the connection. Check the port number, and that the server is running.");
                    if (Has(s, "no common algorithm")) return New(Fault.Config, "This server only offers outdated encryption, so Citadel did not connect.");
                    if (Has(s, "timeout|timed out|did not properly respond|unreachable")) return New(kind, "The server did not answer in time.");
                    return New(kind, "The connection to the server was lost.");
                default: return New(Fault.Unknown, "The connection could not be set up.");
            }
        }
        static EngineFault New(Fault k, string m) { return new EngineFault(k, m); }

        public static EngineFault FromSocket(Exception e)
        {
            for (Exception x = e; x != null; x = x.InnerException)
            {
                var se = x as SocketException;
                if (se == null) continue;
                switch (se.SocketErrorCode)
                {
                    case SocketError.HostNotFound: case SocketError.NoData: case SocketError.TryAgain:
                        return New(Fault.Network, "Server not found. Check the address and your internet connection.");
                    case SocketError.ConnectionRefused:
                        return New(Fault.Network, "The server refused the connection. Check the port number, and that the server is running.");
                }
            }
            return New(Fault.Network, "The server did not answer in time.");
        }
    }

    /// <summary>Everything in this job dies with Citadel, even if Citadel crashes.</summary>
    static class KillJob
    {
        [DllImport("kernel32.dll")] static extern uint SetErrorMode(uint mode);
        [DllImport("kernel32.dll")] static extern uint GetErrorMode();
        [DllImport("kernel32.dll")] static extern int WerSetFlags(uint flags);
        /// <summary>Windows must not write crash dumps of Citadel or its children: memory holds file names and data.
        /// Children inherit the error mode.</summary>
        public static void NoCrashDumps()
        { try { SetErrorMode(GetErrorMode() | 0x0001 | 0x0002); WerSetFlags(1); } catch (EntryPointNotFoundException) { } }
        [StructLayout(LayoutKind.Sequential)]
        struct Limits
        {
            public long a, b; public uint Flags; public UIntPtr c, d; public uint e; public UIntPtr f; public uint g, h;
            public ulong i, j, k, l, m, n; public UIntPtr o, p, q, r;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateJobObjectW(IntPtr sa, string name);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetInformationJobObject(IntPtr job, int cls, ref Limits info, int len);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        static readonly IntPtr Handle = Create();
        static IntPtr Create()
        {
            IntPtr h = CreateJobObjectW(IntPtr.Zero, null);
            // Kill on close, plus no Windows Error Reporting dialog or dump of a process holding private data.
            var l = new Limits { Flags = 0x2000 | 0x400 };
            if (h == IntPtr.Zero || !SetInformationJobObject(h, 9, ref l, Marshal.SizeOf(l))) return IntPtr.Zero;
            return h;
        }
        public static void Add(Process p)
        {
            if (Handle == IntPtr.Zero || !AssignProcessToJobObject(Handle, p.Handle))
                throw new Win32Exception();
        }
    }

    /// <summary>On a PC set to UTF-8, .NET puts a byte order mark in front of everything sent to a child process.
    /// That would silently change the password and the server address, so make sure there is none.</summary>
    static class PlainInput
    {
        static bool Clean { get { return Console.InputEncoding.GetPreamble().Length == 0; } }
        public static void Ensure()
        {
            if (Clean) return;
            var plain = new UTF8Encoding(false);
            var f = typeof(Console).GetField("_inputEncoding", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
            if (f != null) f.SetValue(null, plain);
            if (!Clean) try { Console.InputEncoding = plain; } catch (IOException) { }
            if (!Clean) throw new EngineFault(Fault.Config, "Citadel cannot pass the password on safely on this PC. Please report this problem.");
        }
    }

    /// <summary>A hidden child process. Error output is held in memory, bounded, and thrown away.</summary>
    sealed class Child : IDisposable
    {
        public readonly Process P;
        readonly StringBuilder _err = new StringBuilder();
        readonly Task _pump, _outPump;
        /// <summary>Set once the drive is up: from then on lines are only classified, never kept.</summary>
        volatile bool _forget;
        public void ForgetErrors() { _forget = true; lock (_err) _err.Clear(); }
        /// <summary>Called for each error line, on a background thread.</summary>
        public Action<string> Line;
        public volatile bool SawMountReady;

        public Child(string exe, string args, Dictionary<string, string> env, Action<int> started = null, byte[] stdin = null, StringBuilder stdout = null, Action<string> line = null)
        {
            Line = line;
            var si = new ProcessStartInfo(exe, args)
            {
                UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden,
                RedirectStandardError = true, RedirectStandardOutput = true, RedirectStandardInput = true,
                StandardErrorEncoding = new UTF8Encoding(false), StandardOutputEncoding = new UTF8Encoding(false),
                WorkingDirectory = Environment.SystemDirectory
            };
            var drop = new List<string>();
            foreach (string k in si.EnvironmentVariables.Keys)
                if (k.StartsWith("RCLONE_", StringComparison.OrdinalIgnoreCase) || k.StartsWith("SSH_", StringComparison.OrdinalIgnoreCase)) drop.Add(k);
            foreach (string k in drop) si.EnvironmentVariables.Remove(k);
            si.EnvironmentVariables["GOTRACEBACK"] = "none"; // a crash prints one line to our pipe and writes no dump
            if (env != null) foreach (var kv in env) si.EnvironmentVariables[kv.Key] = kv.Value;
            PlainInput.Ensure();
            P = Process.Start(si);
            try { KillJob.Add(P); }
            catch { Kill(); throw; }
            if (started != null) started(P.Id);
            _pump = Task.Run(() => Pump(P.StandardError, l =>
            {
                if (l.EndsWith("service rclone has been started.", StringComparison.Ordinal)) SawMountReady = true;
                if (!_forget) lock (_err) { _err.Append(l).Append('\n'); if (_err.Length > 16384) _err.Remove(0, _err.Length - 8192); }
                var f = Line; if (f != null) f(l);
            }));
            _outPump = Task.Run(() => Pump(P.StandardOutput, l =>
            {
                if (stdout != null) lock (stdout) if (stdout.Length < 262144) stdout.Append(l).Append('\n');
            }));
            try
            {
                if (stdin != null) P.StandardInput.BaseStream.Write(stdin, 0, stdin.Length);
                P.StandardInput.BaseStream.Close();
            }
            catch (IOException) { }
        }
        static void Pump(StreamReader r, Action<string> f)
        {
            try { string l; while ((l = r.ReadLine()) != null) f(l); }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
            catch (InvalidOperationException) { }
        }
        public string Errors { get { lock (_err) return _err.ToString(); } }
        public bool Exited { get { try { return P.HasExited; } catch { return true; } } }
        public async Task<bool> WaitExit(int ms, CancellationToken tok = default(CancellationToken))
        {
            var sw = Stopwatch.StartNew();
            while (!Exited)
            {
                if (sw.ElapsedMilliseconds > ms) return false;
                await Task.Delay(25, tok).ConfigureAwait(false);
            }
            await Task.WhenAny(Task.WhenAll(_pump, _outPump), Task.Delay(1000)).ConfigureAwait(false);
            return true;
        }
        public void Kill() { try { if (!P.HasExited) { P.Kill(); P.WaitForExit(3000); } } catch (Exception) { } }
        public void Dispose() { Kill(); P.Dispose(); lock (_err) _err.Clear(); }
    }

    /// <summary>rclone's control API: loopback only, random port and credentials per run.</summary>
    sealed class RcClient : IDisposable
    {
        public readonly int Port;
        public readonly string User = EngineTools.RandomHex(16), Pass = EngineTools.RandomHex(32);
        readonly HttpClient _http;
        public RcClient(int port)
        {
            Port = port;
            var uri = new Uri("http://127.0.0.1:" + port + "/");
            var sp = ServicePointManager.FindServicePoint(uri);
            sp.ConnectionLimit = 16; sp.Expect100Continue = false; sp.UseNagleAlgorithm = false;
            _http = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false })
            { BaseAddress = uri, Timeout = Timeout.InfiniteTimeSpan };
            _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Basic",
                Convert.ToBase64String(Encoding.ASCII.GetBytes(User + ":" + Pass)));
        }
        /// <summary>rclone ignores the arguments, without an error, if the content type carries a charset.</summary>
        static HttpContent Json(string s)
        {
            var c = new ByteArrayContent(Encoding.UTF8.GetBytes(s));
            c.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            return c;
        }
        /// <summary>Returns null on any failure or timeout.</summary>
        public async Task<Dictionary<string, object>> Call(string cmd, object args, int timeoutMs, CancellationToken tok = default(CancellationToken), Action<string> onError = null)
        {
            using (var cts = CancellationTokenSource.CreateLinkedTokenSource(tok))
            {
                cts.CancelAfter(timeoutMs);
                try
                {
                    var js = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
                    using (var body = Json(js.Serialize(args ?? new Dictionary<string, object>())))
                    using (var r = await _http.PostAsync(cmd, body, cts.Token).ConfigureAwait(false))
                    {
                        string text = await r.Content.ReadAsStringAsync().ConfigureAwait(false);
                        var d = js.DeserializeObject(text) as Dictionary<string, object>;
                        if (r.IsSuccessStatusCode) return d;
                        if (onError != null) onError(EngineTools.S(d, "error"));
                        return null;
                    }
                }
                catch (Exception) { return null; }
            }
        }
        public void Dispose() { _http.Dispose(); }
    }

    static class EngineTools
    {
        public static string RandomHex(int bytes)
        {
            var b = new byte[bytes];
            using (var r = RandomNumberGenerator.Create()) r.GetBytes(b);
            return Hex(b);
        }
        public static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); }
        public static string Sha(string s) { using (var h = SHA256.Create()) return Hex(h.ComputeHash(Encoding.UTF8.GetBytes(s))); }

        public static int FreePort()
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            try { return ((IPEndPoint)l.LocalEndpoint).Port; } finally { l.Stop(); }
        }

        public static async Task<string> Obscure(string plain, CancellationToken tok)
        {
            if (string.IsNullOrEmpty(plain)) return "";
            if (plain.IndexOfAny(new[] { '\r', '\n', '\0' }) >= 0) throw new EngineFault(Fault.Config, "The password contains a line break. Type it again.");
            var o = new StringBuilder();
            byte[] raw = Encoding.UTF8.GetBytes(plain);
            try
            {
                using (var c = new Child(Paths.EngineExe, "--config \"\" obscure -", null, null, raw, o))
                {
                    if (!await c.WaitExit(15000, tok).ConfigureAwait(false) || c.P.ExitCode != 0) throw new EngineFault(Fault.Unknown, "The connection could not be set up.");
                    return o.ToString().Trim();
                }
            }
            finally { Array.Clear(raw, 0, raw.Length); }
        }

        /// <summary>Connects within the time limit; rtt receives the round-trip time in ms.</summary>
        public static async Task<TcpClient> Dial(string host, int port, int ms, CancellationToken tok, Action<double> rtt = null)
        {
            IPAddress[] ips;
            try
            {
                IPAddress one;
                if (IPAddress.TryParse(host.Trim('[', ']'), out one)) ips = new[] { one };
                else
                {
                    var dns = Dns.GetHostAddressesAsync(host);
                    if (await Task.WhenAny(dns, Task.Delay(ms, tok)).ConfigureAwait(false) != dns)
                    {
                        Forget(dns); tok.ThrowIfCancellationRequested();
                        throw new SocketException((int)SocketError.TimedOut);
                    }
                    ips = await dns.ConfigureAwait(false);
                }
            }
            catch (ArgumentException) { throw new SocketException((int)SocketError.HostNotFound); }
            Exception last = new SocketException((int)SocketError.HostNotFound);
            var sw = Stopwatch.StartNew();
            foreach (var ip in ips)
            {
                int left = (int)Math.Max(1000, ms - sw.ElapsedMilliseconds);
                var c = new TcpClient(ip.AddressFamily) { NoDelay = true };
                try
                {
                    double t0 = sw.Elapsed.TotalMilliseconds;
                    var t = c.ConnectAsync(ip, port);
                    if (await Task.WhenAny(t, Task.Delay(left, tok)).ConfigureAwait(false) == t)
                    {
                        await t.ConfigureAwait(false);
                        if (rtt != null) rtt(sw.Elapsed.TotalMilliseconds - t0);
                        return c;
                    }
                    Forget(t);
                    tok.ThrowIfCancellationRequested();
                    last = new SocketException((int)SocketError.TimedOut);
                }
                catch (SocketException e) { last = e; }
                catch { c.Close(); throw; }
                c.Close();
                if (sw.ElapsedMilliseconds >= ms) break;
            }
            throw last;
        }
        public static async Task<bool> Reachable(string host, int port, int ms, CancellationToken tok)
        {
            try { using (await Dial(host, port, ms, tok).ConfigureAwait(false)) return true; }
            catch (OperationCanceledException) { throw; }
            catch (Exception) { return false; }
        }
        public static void Forget(Task t) { t.ContinueWith(x => { var ignore = x.Exception; }, TaskContinuationOptions.OnlyOnFaulted); }

        [DllImport("kernel32.dll")] static extern uint GetLogicalDrives();
        /// <summary>Asks Windows only; never touches the drive, so it cannot hang.</summary>
        public static bool LetterExists(char c) { return (GetLogicalDrives() & (1u << (char.ToUpperInvariant(c) - 'A'))) != 0; }

        public static long L(Dictionary<string, object> d, string k)
        {
            object o; if (d == null || !d.TryGetValue(k, out o) || o == null) return 0;
            try { return Convert.ToInt64(o); } catch (Exception) { return 0; }
        }
        public static string S(Dictionary<string, object> d, string k)
        { object o; return d != null && d.TryGetValue(k, out o) ? o as string ?? "" : ""; }
        public static IEnumerable<Dictionary<string, object>> List(Dictionary<string, object> d, string k)
        {
            object o; if (d == null || !d.TryGetValue(k, out o)) yield break;
            var a = o as object[]; if (a == null) yield break;
            foreach (object x in a) { var m = x as Dictionary<string, object>; if (m != null) yield return m; }
        }
    }
}
