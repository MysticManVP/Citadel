// End-to-end tests driving the real Citadel.DriveManager against throwaway local servers.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Citadel;

namespace CitadelLab
{
    sealed class Skip : Exception { public Skip(string m) : base(m) { } }
    sealed class Fail : Exception { public Fail(string m) : base(m) { } }

    static partial class TestLab
    {
        static string work, realWork, results, filter;
        static bool quick;
        static IDriveManager mgr;
        static string engineMissing;
        static int pass, failed, skipped;
        static readonly Dictionary<string, Server> servers = new Dictionary<string, Server>();
        static readonly Dictionary<string, string> serverErrors = new Dictionary<string, string>();
        static readonly List<ServerConfig> connected = new List<ServerConfig>();
        const long MB = 1024 * 1024;

        static int Main(string[] args)
        {
            if (Environment.GetEnvironmentVariable("LAB_CHILD") == "burn") return Burn();
            if (Environment.GetEnvironmentVariable("LAB_CHILD") != null) return CrashChild();
            string testDir = null;
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--filter") filter = args[++i];
                else if (args[i] == "--quick") quick = true;
                else if (args[i] == "--testdir") testDir = args[++i];
            }
            if (testDir == null) { Console.Error.WriteLine("usage: TestLab --testdir <dir> [--filter regex] [--quick]"); return 2; }
            Console.OutputEncoding = Encoding.UTF8;
            // Otherwise .NET puts a byte-order mark in front of everything typed into child programs, passwords included.
            Console.InputEncoding = new UTF8Encoding(false);
            Job.Enter();
            Job.timeBeginPeriod(1);
            Windows.Watch();
            // Files live in test\tmp\run-<pid>. That path can exceed 260 characters, which the real app's folder
            // never does, so everything goes through a short junction to it.
            realWork = Path.Combine(testDir, "tmp", "run-" + Process.GetCurrentProcess().Id);
            Directory.CreateDirectory(realWork);
            string shortBase = Path.Combine(Path.GetTempPath(), "citadel-lab");
            Directory.CreateDirectory(shortBase);
            work = Path.Combine(shortBase, Process.GetCurrentProcess().Id.ToString());
            string mk;
            if (Tools.Run("cmd.exe", "/c mklink /J \"" + work + "\" \"" + realWork + "\"", out mk) != 0) throw new Exception("could not create junction: " + mk);
            results = Path.Combine(testDir, Slot == 0 ? "results.txt" : "results-slot" + Slot + ".txt");
            File.WriteAllText(results, "Citadel test lab " + DateTime.Now.ToString("yyyy-MM-dd HH:mm") + (quick ? " quick" : "") +
                (filter != null ? " filter=" + filter : "") + "\r\n", Encoding.UTF8);

            // Must be set before anything touches Paths: keeps the engine out of the real user profile.
            Environment.SetEnvironmentVariable("CITADEL_DATA", Path.Combine(work, "data"));
            if (!Paths.DataRoot.StartsWith(work, StringComparison.OrdinalIgnoreCase)) throw new Exception("data root is not inside test\\tmp");
            Directory.CreateDirectory(Path.GetDirectoryName(Paths.EngineExe));
            File.Copy(Environment.GetEnvironmentVariable("LAB_ENGINE"), Paths.EngineExe, true);

            try { RunAll(); }
            finally
            {
                if (mgr != null) try { Task.Run(() => mgr.Dispose()).Wait(30000); } catch { }
                foreach (var s in servers.Values) s.Dispose();
                try { Directory.Delete(work); } catch { }   // removes the junction only
                try { Directory.Delete(work + "-sshd", true); } catch { }   // sshd refuses paths through a junction, so it has a real folder
                lock (Windows.Seen) Line(Windows.Seen.Count == 0 ? "windows: no console window from the lab became visible" : "windows seen: " + string.Join("; ", Windows.Seen));
                Line("TOTAL pass=" + pass + " fail=" + failed + " skip=" + skipped);
            }
            return failed == 0 ? 0 : 1;
        }

        static void Line(string s)
        {
            Console.WriteLine(s);
            File.AppendAllText(results, s + "\r\n", Encoding.UTF8);
        }

        static void Test(string name, int timeoutSec, Func<string> body)
        {
            if (filter != null && !Regex.IsMatch(name, filter, RegexOptions.IgnoreCase)) return;
            Windows.CurrentTest = name;
            Windows.LastStage = "";
            string status = "PASS", detail = "";
            var sw = Stopwatch.StartNew();
            Exception error = null;
            var t = new Thread(() => { try { detail = body(); } catch (Exception e) { error = e; } }) { IsBackground = true };
            t.Start();
            if (!t.Join(timeoutSec * 1000)) { status = "FAIL"; detail = "hung: no result after " + timeoutSec + " s"; }
            else if (error != null)
            {
                var e = error is AggregateException ? error.InnerException : error;
                status = e is Skip ? "SKIP" : "FAIL";
                detail = e is Skip || e is Fail ? e.Message : e.GetType().Name + ": " + e.Message + " @ " +
                    string.Join(" < ", (e.StackTrace ?? "").Split('\n').Where(l => l.Contains("CitadelLab") || l.Contains("Citadel.")).Take(3).Select(l => l.Trim()));
            }
            if (status == "FAIL" && Windows.LastStage != "") detail += " (last completed step: " + Windows.LastStage + ")";
            if (status == "PASS") pass++; else if (status == "SKIP") skipped++; else failed++;
            Line(string.Format("{0} {1,-44} {2,6:0.0}s  {3}", status, name, sw.Elapsed.TotalSeconds, Regex.Replace(detail ?? "", @"\s+", " ")));
            if (status == "FAIL" && mgr != null) Line("     engine log: " + EngineLogTail());
            foreach (var s in servers.Values) s.Proxy.Reset();
            if (status == "FAIL") ReviveServers();
        }

        /// <summary>rclone serve can deadlock after some operations; a stuck lab server must not fail later tests.</summary>
        static void ReviveServers()
        {
            foreach (var s in servers.Values)
            {
                if (s is SshdServer) continue;
                string o;
                var args = "lsf base: --max-depth 1 --config \"" + Path.Combine(s.Dir, "empty.conf") + "\" --retries 1 --low-level-retries 1 --contimeout 5s --timeout 8s";
                if (Tools.Run(Tools.Rclone, args, out o, s.RemoteEnv(), null, 15000) == 0) continue;
                s.Stop(); s.Start();
                Line("     lab note: the " + s.Kind + " test server stopped answering a plain rclone client; restarted it");
            }
        }

        static string EngineLogTail()
        {
            try
            {
                var f = new DirectoryInfo(Paths.LogDir).GetFiles("*", SearchOption.AllDirectories).OrderByDescending(x => x.LastWriteTimeUtc).FirstOrDefault();
                return f == null ? "(none)" : f.Name + ": " + Tools.Tail(f.FullName, 4);
            }
            catch { return "(none)"; }
        }

        static void Check(bool ok, string message) { if (!ok) throw new Fail(message); }

        // ---------------------------------------------------------------- servers and engine

        static Server Srv(string kind)
        {
            Server s;
            if (servers.TryGetValue(kind, out s)) return s;
            string err;
            if (serverErrors.TryGetValue(kind, out err)) throw new Skip(err);
            try
            {
                s = kind == "sftp" ? (Server)new SftpServer(work) : kind == "sshd" ? new SshdServer(work + "-sshd") : (Server)new FtpsServer(work, kind == "ftps-explicit");
                return servers[kind] = s;
            }
            catch (Exception e)
            {
                if (kind != "sshd") throw;
                serverErrors[kind] = "per-user sshd is not workable here: " + e.Message;
                throw new Skip(serverErrors[kind]);
            }
        }

        static IDriveManager Mgr
        {
            get
            {
                if (mgr != null) return mgr;
                if (engineMissing != null) throw new Skip(engineMissing);
                var type = typeof(TestLab).Assembly.GetType("Citadel.DriveManager");
                if (type == null) throw new Skip(engineMissing = "Citadel.DriveManager is not part of this build (src/Engine*.cs missing or not compiling)");
                return mgr = (IDriveManager)Activator.CreateInstance(type, new object[] { new AppSettings() });
            }
        }

        static ServerConfig Config(Server s, string remotePath = "")
        {
            var c = new ServerConfig { Name = "lab-" + s.Kind + (Slot == 0 ? "" : "-" + Slot), Host = "127.0.0.1", Port = s.Port, User = s.User, Password = s.Password, RemotePath = remotePath, ConnectAtStart = false };
            if (s is FtpsServer)
            {
                c.Protocol = ((FtpsServer)s).Explicit ? Protocol.FtpsExplicit : Protocol.FtpsImplicit;
                c.AllowUntrustedCertificate = true;
            }
            if (s is SshdServer) { c.Auth = AuthKind.KeyFile; c.KeyFile = ((SshdServer)s).ClientKey; }
            return c;
        }

        static TestResult TestServer(ServerConfig c)
        {
            var t = Mgr.TestAsync(c);
            Check(t.Wait(60000), "TestAsync did not finish within 60 s");
            return t.Result;
        }

        /// <summary>What the UI does before first connect: test, then pin host keys or the certificate.</summary>
        static void Pin(ServerConfig c)
        {
            var r = TestServer(c);
            if (c.Protocol != Protocol.Sftp)
            {
                Check(!string.IsNullOrWhiteSpace(r.CertificatePem), "TestAsync returned no certificate to pin: " + r.Message);
                c.PinnedCertificate = r.CertificatePem;
                r = TestServer(c);
                Check(r.Ok, "TestAsync with the pinned certificate failed: " + r.Message);
                return;
            }
            // An unpinned SFTP server is not logged in to: the first test only returns its keys.
            Check(!string.IsNullOrWhiteSpace(r.HostKeys), "TestAsync returned no host keys: " + r.Message);
            c.PinnedHostKeys = r.HostKeys;
            r = TestServer(c);
            Check(r.Ok, "TestAsync failed: " + r.Message);
            c.ServerBanner = r.ServerBanner;
        }

        /// <summary>1 and 2 can run side by side, each with its own drives, ports and results file. 0: alone.</summary>
        public static int Slot { get { int n; return int.TryParse(Environment.GetEnvironmentVariable("LAB_SLOT"), out n) ? n : 0; } }

        static string FreeLetter()
        {
            var sw = Stopwatch.StartNew();
            for (;;)
            {
                var used = Environment.GetLogicalDrives().Select(d => d.Substring(0, 2).ToUpperInvariant()).ToList();
                var l = (Slot == 0 ? new[] { "S:", "T:", "U:", "V:" } : Slot == 1 ? new[] { "S:", "T:" } : new[] { "U:", "V:" }).FirstOrDefault(x => !used.Contains(x));
                if (l != null) return l;
                if (sw.Elapsed.TotalSeconds > 90) throw new Skip("drive letters S: T: U: V: are all in use by other processes");
                Thread.Sleep(1000);
            }
        }

        static DriveStatus WaitState(string id, int seconds, params DriveState[] want)
        {
            var sw = Stopwatch.StartNew();
            for (;;)
            {
                var s = Mgr.GetStatus(id);
                if (s != null && want.Contains(s.State)) return s;
                if (sw.Elapsed.TotalSeconds > seconds) return s ?? new DriveStatus { Message = "no status" };
                Thread.Sleep(50);
            }
        }

        /// <summary>Connects and returns "S:\".</summary>
        static string Connect(ServerConfig c)
        {
            if (string.IsNullOrEmpty(c.DriveLetter)) c.DriveLetter = FreeLetter();
            connected.Add(c);
            var t = Mgr.ConnectAsync(c);
            var s = WaitState(c.Id, 45, DriveState.Connected, DriveState.Error);
            Check(s.State == DriveState.Connected, "connect ended in " + s.State + ": " + s.Message);
            Check(t.Wait(5000), "ConnectAsync task still pending after Connected");
            Check(string.Equals(s.DriveLetter.TrimEnd('\\'), c.DriveLetter, StringComparison.OrdinalIgnoreCase),
                "status letter '" + s.DriveLetter + "' but asked for " + c.DriveLetter);
            return c.DriveLetter + "\\";
        }

        static void Disconnect(ServerConfig c)
        {
            var t = Mgr.DisconnectAsync(c.Id);
            Check(t.Wait(45000), "DisconnectAsync took over 45 s");
            connected.Remove(c);
            var sw = Stopwatch.StartNew();
            while (Directory.Exists(c.DriveLetter + "\\"))
            {
                Check(sw.Elapsed.TotalSeconds < 15, c.DriveLetter + " still present 15 s after disconnect");
                Thread.Sleep(100);
            }
        }

        static void DisconnectLeftovers()
        {
            foreach (var c in connected.ToArray())
                try { Task.Run(() => mgr.DisconnectAsync(c.Id)).Wait(30000); mgr.DeleteCache(c.Id); } catch { }
            connected.Clear();
        }

        /// <summary>A connected drive with a fresh server subfolder to work in.</summary>
        sealed class Mount : IDisposable
        {
            public Server S; public ServerConfig C;
            public string Drive, ServerDir, Dir;
            public Mount(string kind, Action<ServerConfig> tune = null)
            {
                var dm = Mgr;
                S = Srv(kind);
                C = Config(S);
                if (tune != null) tune(C);
                string name = "t" + Guid.NewGuid().ToString("N").Substring(0, 8);
                ServerDir = Path.Combine(S.Root, name);
                Directory.CreateDirectory(ServerDir);
                File.WriteAllText(Path.Combine(ServerDir, "marker.txt"), "marker");
                Pin(C);
                Drive = Connect(C);
                Dir = Drive + name;
                Check(File.Exists(Dir + "\\marker.txt"), "server folder not visible through the drive");
            }
            public string D(string rel) { return Path.Combine(Dir, rel); }
            public string H(string rel) { return Path.Combine(ServerDir, rel); }
            public void Dispose()
            {
                S.Proxy.Reset();
                try { Disconnect(C); mgr.DeleteCache(C.Id); } catch { DisconnectLeftovers(); }
            }
        }

        // ---------------------------------------------------------------- file helpers

        static string WriteRandom(string path, long size)
        {
            var rng = new Random(Guid.NewGuid().GetHashCode());
            var buf = new byte[1 << 20];
            using (var sha = SHA256.Create())
            {
                using (var f = File.Create(path))
                    for (long left = size; left > 0;)
                    {
                        int n = (int)Math.Min(buf.Length, left);
                        rng.NextBytes(buf);
                        f.Write(buf, 0, n);
                        sha.TransformBlock(buf, 0, n, null, 0);
                        left -= n;
                    }
                sha.TransformFinalBlock(buf, 0, 0);
                return BitConverter.ToString(sha.Hash);
            }
        }

        static string Hash(string path)
        {
            using (var sha = SHA256.Create())
            using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 20))
                return BitConverter.ToString(sha.ComputeHash(f));
        }

        static double Until(Func<bool> cond, int seconds, string what)
        {
            var sw = Stopwatch.StartNew();
            for (;;)
            {
                try { if (cond()) return sw.Elapsed.TotalSeconds; } catch (IOException) { } catch (UnauthorizedAccessException) { }
                Check(sw.Elapsed.TotalSeconds < seconds, "not after " + seconds + " s: " + what);
                Thread.Sleep(50);
            }
        }

        static double OnServer(string path, long size, string hash, int seconds = 120)
        {
            return Until(() => File.Exists(path) && new FileInfo(path).Length == size && Hash(path) == hash, seconds,
                "server copy of " + Path.GetFileName(path) + " matches (exists=" + File.Exists(path) + ")");
        }

        static double Rate(Func<long> counter, double seconds)
        {
            var sw = Stopwatch.StartNew();
            long a = counter();
            Thread.Sleep((int)(seconds * 1000));
            return (counter() - a) / sw.Elapsed.TotalSeconds;
        }
        static string MBs(double bytesPerSec) { return (bytesPerSec / MB).ToString("0.00") + " MB/s"; }

        // ---------------------------------------------------------------- tests

        static void RunAll()
        {
            Harness();
            var kinds = quick ? new[] { "sftp", "ftps-explicit", "sshd" } : new[] { "sftp", "ftps-explicit", "ftps-implicit", "sshd" };
            foreach (var k in kinds) Suite(k);
            RemotePaths();
            Concurrent();
            Throughput();
            BusyPc();
            RenameRaces();
            Idle();
            Limits();
            Security();
            Resilience(); ServerLimits(); OtherPrograms();
            SecurityAndPrivacy();
            StreamingTests();
            DisposeTest();
        }

        /// <summary>Checks of the lab itself; these need no engine.</summary>
        static void Harness()
        {
            Test("harness.proxy.latency_and_bandwidth", 60, () =>
            {
                var l = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
                l.Start();
                new Thread(() =>
                {
                    try
                    {
                        for (;;)
                        {
                            var e = l.AcceptTcpClient();
                            new Thread(() => { try { e.GetStream().CopyTo(e.GetStream(), 65536); } catch { } }) { IsBackground = true }.Start();
                        }
                    }
                    catch { }
                }) { IsBackground = true }.Start();
                using (var p = new Proxy(((System.Net.IPEndPoint)l.LocalEndpoint).Port))
                using (var c = new System.Net.Sockets.TcpClient("127.0.0.1", p.Port))
                {
                    p.DelayMs = 40;
                    var s = c.GetStream();
                    var one = new byte[1];
                    var sw = Stopwatch.StartNew();
                    for (int i = 0; i < 10; i++) { s.Write(one, 0, 1); s.Read(one, 0, 1); }
                    double rtt = sw.Elapsed.TotalMilliseconds / 10;
                    var data = new byte[64 * MB];
                    sw.Restart();
                    var w = Task.Run(() => s.Write(data, 0, data.Length));
                    var buf = new byte[65536];
                    for (long got = 0; got < data.Length;) { int n = s.Read(buf, 0, buf.Length); Check(n > 0, "echo closed"); got += n; }
                    double rate = data.Length / sw.Elapsed.TotalSeconds;
                    l.Stop();
                    Check(rtt >= 79 && rtt < 100, "rtt " + rtt.ToString("0") + " ms, wanted 80");
                    Check(rate > 40 * MB, "delayed proxy only " + MBs(rate));
                    return "rtt " + rtt.ToString("0.0") + " ms, 64 MB round trip at " + MBs(rate);
                }
            });
            foreach (var kind in new[] { "sftp", "ftps-explicit", "ftps-implicit", "sshd" })
                Test("harness.server." + kind, 90, () =>
                {
                    var s = Srv(kind);
                    var env = s.RemoteEnv();
                    string local = Path.Combine(work, "h-" + kind), back = local + ".back", o;
                    string hash = WriteRandom(local, 4 * MB);
                    string dest = s is SshdServer ? "base:/" + s.Root.Replace('\\', '/') + "/h.bin" : "base:h.bin";
                    string common = " --config \"" + Path.Combine(s.Dir, "empty.conf") + "\" --retries 1 --low-level-retries 1 --contimeout 10s --timeout 20s";
                    s.Proxy.DelayMs = 5;
                    Check(Tools.Run(Tools.Rclone, "copyto \"" + local + "\" \"" + dest + "\"" + common, out o, env, null, 60000) == 0, "upload: " + o);
                    Check(Hash(Path.Combine(s.Root, "h.bin")) == hash, "server content differs");
                    Check(Tools.Run(Tools.Rclone, "copyto \"" + dest + "\" \"" + back + "\"" + common, out o, env, null, 60000) == 0, "download: " + o);
                    Check(Hash(back) == hash, "downloaded content differs");
                    Check(s.Proxy.Stats.Up > 4 * MB && s.Proxy.Stats.Down > 4 * MB, "proxy did not carry the data: up " + s.Proxy.Stats.Up + " down " + s.Proxy.Stats.Down);
                    File.Delete(Path.Combine(s.Root, "h.bin"));
                    return "raw rclone 4 MB round trip through proxy ok" + (s is FtpsServer && Proxy.PassiveOnAllInterfaces
                        ? " (note: rclone serve ftp binds passive ports on all interfaces, not only 127.0.0.1)" : "");
                });
        }

        static void Suite(string kind)
        {
            bool full = kind == "sftp" || kind == "ftps-explicit";
            Mount m = null;
            string p = kind + ".";
            Test(p + "connect", 120, () =>
            {
                var sw = Stopwatch.StartNew();
                m = new Mount(kind);
                return m.C.DriveLetter + " connected in " + sw.Elapsed.TotalSeconds.ToString("0.0") + " s (incl. host key test)";
            });
            Func<Mount> M = () =>
            {
                if (m != null) return m;
                if (filter != null) return m = new Mount(kind);   // filtered run that left out .connect
                var dm = Mgr;
                throw new Skip("no connected drive (see " + p + "connect)");
            };
            Test(p + "drive_type_network", 30, () =>
            {
                var d = new DriveInfo(M().C.DriveLetter);
                Check(d.DriveType == DriveType.Network, "DriveType is " + d.DriveType);
                var u = new StringBuilder(260); int len = 260;
                int rc = WNetGetConnection(M().C.DriveLetter, u, ref len);
                return "DriveType=Network, UNC=" + (rc == 0 ? u.ToString() : "(none, WNet error " + rc + ")");
            });
            var sizes = new List<long> { 0, 1, MB };
            sizes.Add(quick ? 16 * MB : full ? 200 * MB : 32 * MB);
            foreach (long size in sizes)
            {
                string label = size >= MB ? size / MB + "MB" : size + "B";
                Test(p + "upload_" + label, 300, () =>
                {
                    var x = M();
                    string local = Path.Combine(work, "u.bin"), hash = WriteRandom(local, size), name = "up" + size + ".bin";
                    File.Copy(local, x.D(name), true);
                    double s = OnServer(x.H(name), size, hash, 240);
                    Check(Hash(x.D(name)) == hash, "read back through drive differs");
                    return "server SHA-256 matches " + s.ToString("0.0") + " s after the copy returned";
                });
                Test(p + "download_" + label, 300, () =>
                {
                    var x = M();
                    string name = "down" + size + ".bin", hash = WriteRandom(x.H(name), size);
                    Until(() => File.Exists(x.D(name)), 20, "server file appears on drive");
                    Until(() => new FileInfo(x.D(name)).Length == size, 20, "drive shows size " + size);
                    var sw = Stopwatch.StartNew();
                    Check(Hash(x.D(name)) == hash, "SHA-256 through drive differs");
                    return "SHA-256 matches" + (size >= MB ? ", " + MBs(size / sw.Elapsed.TotalSeconds) : "");
                });
            }
            Test(p + "300_small_files", 300, () =>
            {
                var x = M();
                int n = quick ? 60 : 300;
                Directory.CreateDirectory(x.D("small"));
                var rng = new Random(1);
                var data = new Dictionary<string, byte[]>();
                for (int i = 0; i < n; i++) { var b = new byte[rng.Next(1, 4096)]; rng.NextBytes(b); data["f" + i + ".dat"] = b; }
                var sw = Stopwatch.StartNew();
                foreach (var kv in data) File.WriteAllBytes(x.D("small\\" + kv.Key), kv.Value);
                double wrote = sw.Elapsed.TotalSeconds;
                Until(() => data.All(kv => File.Exists(x.H("small\\" + kv.Key)) && new FileInfo(x.H("small\\" + kv.Key)).Length == kv.Value.Length &&
                    File.ReadAllBytes(x.H("small\\" + kv.Key)).SequenceEqual(kv.Value)), 180, "all " + n + " files correct on server");
                double done = sw.Elapsed.TotalSeconds;
                Check(Directory.GetFiles(x.D("small")).Length == n, "drive lists " + Directory.GetFiles(x.D("small")).Length + " of " + n);
                return n + " files: written in " + wrote.ToString("0.0") + " s, all on server after " + done.ToString("0.0") + " s";
            });
            Test(p + "unicode_spaces_long_names", 180, () =>
            {
                var x = M();
                var names = new[] { "with space  two.txt", "ünïcødé-日本語-Ελληνικά.txt", "emoji-\U0001F600.txt", "a#b%c&d'e(f)[g]{h}+=;,~!@$^.txt",
                    new string('L', 120) + ".txt" };
                var bad = new List<string>();
                foreach (var n in names)
                {
                    try
                    {
                        File.WriteAllText(x.D(n), "content of " + n);
                        Until(() => File.Exists(x.H(n)) && File.ReadAllText(x.H(n)) == "content of " + n, 20, "on server");
                        string sn = "srv " + n;
                        File.WriteAllText(x.H(sn), "from server");
                        Until(() => Directory.GetFiles(x.Dir).Any(f => Path.GetFileName(f) == sn) && File.ReadAllText(x.D(sn)) == "from server", 20, "server-made name readable on drive");
                    }
                    catch (Exception e) { bad.Add("'" + (n.Length > 40 ? n.Substring(0, 20) + "..(" + n.Length + " chars)" : n) + "': " + e.Message); }
                }
                Check(bad.Count == 0, string.Join("; ", bad));
                return names.Length + " names correct in both directions";
            });
            Test(p + "rename_overwrite_delete", 120, () =>
            {
                var x = M();
                File.WriteAllText(x.D("a.txt"), "first version, long");
                Until(() => File.ReadAllText(x.H("a.txt")) == "first version, long", 30, "created");
                File.Move(x.D("a.txt"), x.D("b.txt"));
                Until(() => !File.Exists(x.H("a.txt")) && File.ReadAllText(x.H("b.txt")) == "first version, long", 30, "renamed on server");
                File.WriteAllText(x.D("b.txt"), "second");
                Until(() => File.ReadAllText(x.H("b.txt")) == "second", 30, "overwritten (shorter) on server");
                Check(File.ReadAllText(x.D("b.txt")) == "second", "drive still shows old content");
                File.Delete(x.D("b.txt"));
                Until(() => !File.Exists(x.H("b.txt")), 30, "deleted on server");
                Check(!File.Exists(x.D("b.txt")), "drive still shows deleted file");
                return "rename, shorter overwrite, delete reached the server";
            });
            Test(p + "append_random_access", 180, () =>
            {
                var x = M();
                var expect = new byte[3 * MB];
                new Random(7).NextBytes(expect);
                File.WriteAllBytes(x.H("ra.bin"), expect);
                Until(() => new FileInfo(x.D("ra.bin")).Length == expect.Length, 30, "seen on drive");
                using (var f = new FileStream(x.D("ra.bin"), FileMode.Open, FileAccess.ReadWrite))
                {
                    var rng = new Random(9);
                    for (int i = 0; i < 25; i++)
                    {
                        int at = rng.Next(expect.Length - 5000), len = rng.Next(1, 5000);
                        var r = new byte[len];
                        f.Position = at;
                        int got = 0; while (got < len) { int n = f.Read(r, got, len - got); Check(n > 0, "short read"); got += n; }
                        Check(r.SequenceEqual(expect.Skip(at).Take(len)), "random read differs at " + at);
                        rng.NextBytes(r);
                        f.Position = at; f.Write(r, 0, len);
                        Buffer.BlockCopy(r, 0, expect, at, len);
                    }
                }
                using (var f = new FileStream(x.D("ra.bin"), FileMode.Append)) f.Write(expect, 0, 100000);
                var all = expect.Concat(expect.Take(100000)).ToArray();
                Until(() => new FileInfo(x.H("ra.bin")).Length == all.Length && File.ReadAllBytes(x.H("ra.bin")).SequenceEqual(all), 60, "patched+appended file identical on server");
                return "25 random read/writes and an append identical on server";
            });
            Test(p + "nested_folders", 120, () =>
            {
                var x = M();
                Directory.CreateDirectory(x.D("n1\\n2\\n3\\n4"));
                File.WriteAllText(x.D("n1\\n2\\n3\\n4\\deep.txt"), "deep");
                Until(() => File.ReadAllText(x.H("n1\\n2\\n3\\n4\\deep.txt")) == "deep", 30, "deep file on server");
                Directory.Move(x.D("n1\\n2"), x.D("n1\\moved"));
                Until(() => File.Exists(x.H("n1\\moved\\n3\\n4\\deep.txt")) && !Directory.Exists(x.H("n1\\n2")), 30, "folder rename on server");
                Directory.Delete(x.D("n1"), true);
                Until(() => !Directory.Exists(x.H("n1")), 30, "recursive delete on server");
                return "create, folder rename, recursive delete";
            });
            Test(p + "server_change_visible", 240, () =>
            {
                var x = M();
                File.WriteAllText(x.H("vis-mod.txt"), "1");
                Until(() => File.Exists(x.D("vis-mod.txt")), 60, "setup file visible");
                Func<string[]> list = () => new DirectoryInfo(x.Dir).GetFiles().Select(f => f.Name + ":" + f.Length).ToArray();
                list();
                Thread.Sleep(1000);
                var times = new List<double>();
                File.WriteAllText(x.H("vis-new.txt"), "new");
                times.Add(Until(() => list().Contains("vis-new.txt:3"), 60, "new file listed"));
                File.WriteAllText(x.H("vis-mod.txt"), "12345");
                times.Add(Until(() => list().Contains("vis-mod.txt:5"), 60, "new size listed"));
                File.Delete(x.H("vis-new.txt"));
                times.Add(Until(() => !list().Any(n => n.StartsWith("vis-new.txt:")), 60, "deletion listed"));
                string text = string.Format("create {0:0.0} s, modify {1:0.0} s, delete {2:0.0} s", times[0], times[1], times[2]);
                Check(times.Max() <= 10, text + " (limit 10 s with LiveRefreshSeconds=3)");
                return text;
            });
            Test(p + "disconnect", 90, () =>
            {
                var x = M();
                Disconnect(x.C);
                Check(mgr.GetStatus(x.C.Id).State == DriveState.Disconnected, "state " + mgr.GetStatus(x.C.Id).State);
                return x.C.DriveLetter + " removed";
            });
            if (mgr != null) DisconnectLeftovers();
        }

        [System.Runtime.InteropServices.DllImport("mpr.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        static extern int WNetGetConnection(string local, StringBuilder remote, ref int length);

        static void RemotePaths()
        {
            foreach (var kind in new[] { "sftp", "ftps-explicit", "sshd" })
                Test("paths.empty_and_explicit." + kind, 150, () =>
                {
                    var dm = Mgr;
                    var s = Srv(kind);
                    Directory.CreateDirectory(Path.Combine(s.Root, "pp\\inner dir"));
                    File.WriteAllText(Path.Combine(s.Root, "at-root.txt"), "r");
                    File.WriteAllText(Path.Combine(s.Root, "pp\\inner dir\\inside.txt"), "i");
                    string explicitPath = s is SshdServer ? "/" + s.Root.Replace('\\', '/') + "/pp/inner dir" : "pp/inner dir";
                    var cases = new List<string[]> { new[] { "", "at-root.txt" }, new[] { explicitPath, "inside.txt" } };
                    if (!(s is SshdServer)) cases.Add(new[] { "/pp/inner dir", "inside.txt" });
                    foreach (var k in cases)
                    {
                        var c = Config(s, k[0]);
                        Pin(c);
                        var drive = Connect(c);
                        bool ok = File.Exists(drive + k[1]);
                        if (ok) File.WriteAllText(drive + "w-" + k[1], "written");
                        if (ok) Until(() => File.Exists(Path.Combine(s.Root, k[0] == "" ? "" : "pp\\inner dir", "w-" + k[1])), 30, "write lands in the right server folder");
                        string listed = string.Join(",", Directory.GetFileSystemEntries(drive).Take(8).Select(Path.GetFileName));
                        Disconnect(c); mgr.DeleteCache(c.Id);
                        Check(ok, "RemotePath='" + k[0] + "' does not show " + k[1] + "; shows: " + listed);
                    }
                    return cases.Count + " RemotePath forms ok";
                });
            if (mgr != null) DisconnectLeftovers();
        }

        static void Concurrent()
        {
            foreach (var kind in new[] { "sftp", "ftps-explicit" })
                Test("concurrent.8_files." + kind, 300, () =>
                {
                    using (var m = new Mount(kind))
                    {
                        long size = (quick ? 4 : 24) * MB;
                        var up = new string[8]; var down = new string[8];
                        for (int i = 0; i < 8; i++) { up[i] = WriteRandom(Path.Combine(work, "c" + i), size); down[i] = WriteRandom(m.H("d" + i), size); }
                        Until(() => File.Exists(m.D("d7")) && new FileInfo(m.D("d0")).Length == size, 30, "server files listed");
                        var sw = Stopwatch.StartNew();
                        var tasks = new List<Task>();
                        for (int i = 0; i < 8; i++)
                        {
                            int n = i;
                            tasks.Add(Task.Factory.StartNew(() => File.Copy(Path.Combine(work, "c" + n), m.D("u" + n)), TaskCreationOptions.LongRunning));
                            tasks.Add(Task.Factory.StartNew(() => Check(Hash(m.D("d" + n)) == down[n], "download " + n + " corrupt"), TaskCreationOptions.LongRunning));
                        }
                        Task.WaitAll(tasks.ToArray());
                        for (int i = 0; i < 8; i++) OnServer(m.H("u" + i), size, up[i]);
                        return "8 up + 8 down of " + size / MB + " MB intact, " + MBs(16 * size / sw.Elapsed.TotalSeconds) + " aggregate";
                    }
                });
        }

        /// <summary>A program using every processor core, as a game or video export does.</summary>
        static int Burn()
        {
            for (int i = 0; i < Environment.ProcessorCount; i++) new Thread(() => { for (;;) Thread.SpinWait(1000); }) { IsBackground = true }.Start();
            Thread.Sleep(60000);
            return 0;
        }

        /// <summary>Windows reads ahead with several requests at once. If they arrive out of order the engine must wait
        /// a moment, not close the connection and log in again.</summary>
        static void BusyPc()
        {
            foreach (var kind in new[] { "ftps-explicit", "sftp" })
                Test("busy_pc.copy_keeps_its_connection." + kind, 200, () =>
                {
                    using (var m = new Mount(kind))
                    {
                        string h = WriteRandom(m.H("f.bin"), 200 * MB), back = Path.Combine(work, "busy.bin");
                        Until(() => File.Exists(m.D("f.bin")) && new FileInfo(m.D("f.bin")).Length == 200 * MB, 30, "listed");
                        var psi = new ProcessStartInfo(Process.GetCurrentProcess().MainModule.FileName) { UseShellExecute = false, CreateNoWindow = true };
                        psi.EnvironmentVariables["LAB_CHILD"] = "burn";
                        var times = new List<double>(); var conns = new List<int>(); int before = Volatile.Read(ref m.S.Proxy.Stats.Connections);
                        using (var burn = Process.Start(psi))
                        {
                            try
                            {
                                var all = Stopwatch.StartNew();
                                while (all.Elapsed.TotalSeconds < 40 && times.Count < 15)
                                {
                                    int c0 = Volatile.Read(ref m.S.Proxy.Stats.Connections);
                                    var sw = Stopwatch.StartNew(); File.Copy(m.D("f.bin"), back, true);
                                    times.Add(sw.Elapsed.TotalSeconds); conns.Add(Volatile.Read(ref m.S.Proxy.Stats.Connections) - c0);
                                }
                            }
                            finally { try { burn.Kill(); } catch (InvalidOperationException) { } }
                        }
                        int used = Volatile.Read(ref m.S.Proxy.Stats.Connections) - before;
                        Check(Hash(back) == h, "content differs");
                        // With every core taken an odd copy can still have a bad spell; the usual one must not.
                        int slow = conns.Count(x => x > 10);
                        times.Sort();
                        string text = times.Count + " copies of 200 MB, " + used + " connections, usual time " + times[times.Count / 2].ToString("0.0") + " s, slowest " +
                            times[times.Count - 1].ToString("0.0") + " s, " + slow + " with a reconnecting spell";
                        Check(slow <= times.Count / 4, "keeps reconnecting: " + text);
                        return text;
                    }
                });
        }

        /// <summary>People leave drives alone for a while. The next thing they do must simply work, also when the server
        /// has hung up in the meantime, and an unused drive must not keep logging in.</summary>
        static void Idle()
        {
            foreach (var kind in new[] { "ftps-explicit", "ftps-implicit", "sftp" })
                foreach (bool dropped in new[] { false, true })
                    Test("idle." + (dropped ? "server_hung_up." : "works_at_once.") + kind, 400, () =>
                    {
                        using (var x = new Mount(kind))
                        {
                            double worst = 0; int loginsIdle = 0;
                            for (int round = 0; round < 3; round++)
                            {
                                string n = "r" + round + "-";
                                for (int k = 0; k < 12; k++) File.WriteAllBytes(x.D(n + k), new byte[200000]);
                                for (int k = 0; k < 12; k++) { var f = x.H(n + k); Until(() => File.Exists(f), 30, "burst"); }
                                var stats = x.S.Proxy.Stats; Thread.Sleep(3000);
                                int before = kind == "sftp" ? stats.Connections : stats.PasswordCommands;
                                Thread.Sleep(dropped ? 8000 : 42000);
                                loginsIdle += (kind == "sftp" ? stats.Connections : stats.PasswordCommands) - before;
                                if (dropped) { x.S.Proxy.KillAll(); Thread.Sleep(1000); }
                                foreach (var act in new Action[] {
                                    () => Check(Directory.GetFiles(x.Dir).Length >= 12, "listing incomplete"),
                                    () => Check(File.ReadAllBytes(x.D(n + "3")).Length == 200000, "short read"),
                                    () => { File.WriteAllText(x.D("z" + round), "z"); Until(() => File.Exists(x.H("z" + round)), 20, "small upload"); },
                                    () => { File.Move(x.D("z" + round), x.D("y" + round)); Until(() => File.Exists(x.H("y" + round)), 20, "rename"); },
                                    () => { File.Delete(x.D("y" + round)); Until(() => !File.Exists(x.H("y" + round)), 20, "delete"); } })
                                { var sw = Stopwatch.StartNew(); act(); worst = Math.Max(worst, sw.Elapsed.TotalSeconds); }
                            }
                            string text = "3 rounds, slowest step " + worst.ToString("0.0") + " s" + (dropped ? "" : ", " + loginsIdle + " logins while idle for 126 s");
                            Check(worst < 6 && (dropped || loginsIdle <= (kind == "sftp" ? 9 : 0)), text);
                            return text;
                        }
                    });
        }

        /// <summary>Save, rename the moment the upload lands, save again: rclone may keep using the old name, so the
        /// newest version ended up in the wrong file. Rare per round, hence many rounds.</summary>
        static void RenameRaces()
        {
            foreach (var kind in new[] { "ftps-explicit", "sftp" })
            {
                Test("rename_race.latest_save_gets_the_right_name." + kind, 400, () =>
                {
                    using (var x = new Mount(kind))
                    {
                        int n = 0;
                        for (var all = Stopwatch.StartNew(); all.Elapsed.TotalSeconds < 150; n++)
                        {
                            string a = "a" + n + ".txt", b = "b" + n + ".txt";
                            File.WriteAllText(x.D(a), "first version, long");
                            Until(() => File.ReadAllText(x.H(a)) == "first version, long", 30, "created, round " + n);
                            File.Move(x.D(a), x.D(b));
                            Until(() => !File.Exists(x.H(a)) && File.ReadAllText(x.H(b)) == "first version, long", 30, "renamed, round " + n);
                            File.WriteAllText(x.D(b), "second");
                            Until(() => File.ReadAllText(x.H(b)) == "second" && !File.Exists(x.H(a)), 30, "second save under its own name, round " + n);
                        }
                        return n + " rounds right";
                    }
                });
                Test("rename_race.repaired_before_closing." + kind, 400, () =>
                {
                    int n = 0;
                    for (; n < 12; n++)
                        using (var x = new Mount(kind))
                        {
                            File.WriteAllText(x.D("a.txt"), "first version, long");
                            Until(() => File.ReadAllText(x.H("a.txt")) == "first version, long", 30, "created");
                            File.Move(x.D("a.txt"), x.D("b.txt"));
                            Until(() => mgr.GetStatus(x.C.Id).PendingUploads == 0, 30, "nothing waiting");
                            Thread.Sleep(700);
                            Disconnect(x.C);
                            Check(File.Exists(x.H("b.txt")) && !File.Exists(x.H("a.txt")), "closed with the file under its old name, round " + n);
                        }
                    return n + " rounds right";
                });
                Test("rename_race.deleted_files_stay_deleted." + kind, 400, () =>
                {
                    using (var x = new Mount(kind))
                    {
                        int n = 0, hidden = 0; var rng = new Random();
                        for (var all = Stopwatch.StartNew(); all.Elapsed.TotalSeconds < 150; n++)
                        {
                            string a = "a" + n + ".txt", b = "b" + n + ".txt";
                            File.WriteAllText(x.D(a), "short lived");
                            Until(() => File.Exists(x.H(a)), 30, "created, round " + n);
                            File.Move(x.D(a), x.D(b));
                            // Half the time at the worst moment, just as the repair lands; otherwise before or after it.
                            if (n % 2 == 0) Until(() => File.Exists(x.H(b)), 30, "renamed, round " + n); else Thread.Sleep(rng.Next(0, 4000));
                            // Windows calls deleting a file it does not list a success. For a moment after a mix-up the drive
                            // still lists the old name, and nobody can delete what is not there yet: wait for it, and count.
                            bool listed = File.Exists(x.D(b));
                            File.Delete(x.D(b));
                            if (!listed) { hidden++; Until(() => File.Exists(x.D(b)), 10, "listed under its new name, round " + n); File.Delete(x.D(b)); }
                            Until(() => !File.Exists(x.H(a)) && !File.Exists(x.H(b)), 30, "deleted, round " + n);
                        }
                        Thread.Sleep(5000);
                        var left = Directory.GetFiles(x.ServerDir).Select(Path.GetFileName).Where(f => f != "marker.txt").ToArray();
                        Check(left.Length == 0, "came back: " + string.Join(", ", left));
                        Check(Directory.GetFiles(x.Dir).Length == 1, "drive still shows deleted files");
                        return n + " rounds, nothing came back; new name not listed yet in " + hidden;
                    }
                });
                Test("rename_race.other_peoples_files_are_left_alone." + kind, 300, () =>
                {
                    using (var x = new Mount(kind))
                    {
                        for (int n = 0; n < 12; n++)
                        {
                            File.WriteAllText(x.D("a" + n), "mine"); Until(() => File.Exists(x.H("a" + n)), 30, "up");
                            File.Move(x.D("a" + n), x.D("b" + n));
                        }
                        Until(() => Enumerable.Range(0, 12).All(n => !File.Exists(x.H("a" + n)) && File.Exists(x.H("b" + n))), 40, "all renamed");
                        Thread.Sleep(6000);
                        for (int n = 0; n < 12; n++) File.WriteAllText(x.H("a" + n), "someone else's");
                        for (int k = 0; k < 4; k++) { File.WriteAllText(x.D("other" + k), "more uploads"); Until(() => File.Exists(x.H("other" + k)), 30, "up"); Thread.Sleep(2500); }
                        for (int n = 0; n < 12; n++)
                            Check(File.ReadAllText(x.H("a" + n)) == "someone else's" && File.ReadAllText(x.H("b" + n)) == "mine", "touched a file somebody else made: " + n);
                        // Saving ours again must not disturb theirs, whatever the sizes.
                        for (int n = 0; n < 12; n++) File.WriteAllText(x.D("b" + n), n % 2 == 0 ? "mine, changed" : "someone else's".Replace('s', 'S'));
                        Until(() => Enumerable.Range(0, 12).All(n => File.ReadAllText(x.H("b" + n)) == (n % 2 == 0 ? "mine, changed" : "someone else's".Replace('s', 'S'))), 40, "ours saved again");
                        Thread.Sleep(8000);
                        for (int n = 0; n < 12; n++)
                            Check(File.ReadAllText(x.H("a" + n)) == "someone else's" && File.ReadAllText(x.H("b" + n)).Contains(n % 2 == 0 ? "mine" : "Someone"), "disturbed a file somebody else made: " + n);
                        // Deleting ours must not take theirs along either.
                        for (int n = 0; n < 12; n++) File.Delete(x.D("b" + n));
                        Until(() => Enumerable.Range(0, 12).All(n => !File.Exists(x.H("b" + n))), 40, "ours deleted");
                        Thread.Sleep(8000);
                        for (int n = 0; n < 12; n++) Check(File.Exists(x.H("a" + n)) && File.ReadAllText(x.H("a" + n)) == "someone else's", "deleted a file somebody else made: " + n);
                        return "12 new files under old names untouched, also when ours were deleted";
                    }
                });
            }
        }

        static void Throughput()
        {
            foreach (var kind in new[] { "sftp", "ftps-explicit", "sshd" })
                foreach (int delay in new[] { 0, 40 })
                    Test("throughput." + kind + (delay == 0 ? ".local" : ".rtt80ms"), 600, () =>
                    {
                        using (var m = new Mount(kind))
                        {
                            long size = (quick ? 16 : delay == 0 ? 200 : 100) * MB;
                            string local = Path.Combine(work, "tp.bin"), back = local + ".back", o;
                            string hash = WriteRandom(local, size);
                            var env = m.S.RemoteEnv();
                            string remoteDir = "base:" + (m.S is SshdServer ? "/" + m.ServerDir.Replace('\\', '/') : Path.GetFileName(m.ServerDir));
                            string common = " --config \"" + Path.Combine(m.S.Dir, "empty.conf") + "\" --retries 1";
                            m.S.Proxy.DelayMs = delay;

                            // The middle of three, because single measurements swing a lot on a local connection.
                            int times = delay == 0 && !quick ? 3 : 1;
                            var rawUps = new List<double>(); var rawDowns = new List<double>(); var ups = new List<double>(); var downs = new List<double>(); double copyReturned = 0;
                            Func<List<double>, double> middle = l => l.OrderBy(v => v).ElementAt(l.Count / 2);
                            int again = 0; var states = new HashSet<string>(); var curve = new List<string>(); var up = new Stopwatch();
                            Action<string, DriveStatus> note = (id, st) => { lock (states) { again = Math.Max(again, st.FailedUploads); states.Add(st.State.ToString()); if (up.IsRunning) curve.Add(up.Elapsed.TotalSeconds.ToString("0.0") + "s:" + (st.UploadBytesPerSec / MB).ToString("0")); } };
                            mgr.StatusChanged += note; int logins = m.S.Proxy.Stats.PasswordCommands;
                            for (int k = 0; k < times; k++)
                            {
                                var sw = Stopwatch.StartNew();
                                Check(Tools.Run(Tools.Rclone, "copyto \"" + local + "\" \"" + remoteDir + "/raw" + k + ".bin\"" + common, out o, env) == 0, "raw upload: " + o);
                                rawUps.Add(size / sw.Elapsed.TotalSeconds);
                                File.Delete(back);
                                WriteRandom(m.H("raw-down" + k + ".bin"), size);
                                sw.Restart();
                                Check(Tools.Run(Tools.Rclone, "copyto \"" + remoteDir + "/raw-down" + k + ".bin\" \"" + back + "\"" + common, out o, env) == 0, "raw download: " + o);
                                rawDowns.Add(size / sw.Elapsed.TotalSeconds);

                                // Upload time runs until the server holds the whole file, write-back delay included.
                                string drv = "drv" + k + ".bin", ddown = "drv-down" + k + ".bin";
                                sw.Restart(); up.Restart();
                                File.Copy(local, m.D(drv));
                                copyReturned = sw.Elapsed.TotalSeconds;
                                Until(() => File.Exists(m.H(drv)) && new FileInfo(m.H(drv)).Length == size && mgr.GetStatus(m.C.Id).PendingUploads == 0, 400, "upload complete");
                                ups.Add(size / sw.Elapsed.TotalSeconds); up.Stop();
                                Check(Hash(m.H(drv)) == hash, "server content differs");

                                string dh = WriteRandom(m.H(ddown), size);
                                Until(() => new FileInfo(m.D(ddown)).Length == size, 30, "listed");
                                File.Delete(back);
                                sw.Restart();
                                File.Copy(m.D(ddown), back);
                                downs.Add(size / sw.Elapsed.TotalSeconds);
                                Check(Hash(back) == dh, "downloaded content differs");
                                foreach (string f in new[] { "raw" + k + ".bin", "raw-down" + k + ".bin", drv, ddown }) File.Delete(m.H(f));
                            }
                            double rawUp = middle(rawUps), rawDown = middle(rawDowns), drvUp = middle(ups), drvDown = middle(downs);
                            string text = string.Format("{0} MB: up drive {1} vs raw rclone {2} ({3:0}%), copy returned in {4:0.0} s; down drive {5} vs raw {6} ({7:0}%)",
                                size / MB, MBs(drvUp), MBs(rawUp), 100 * drvUp / rawUp, copyReturned, MBs(drvDown), MBs(rawDown), 100 * drvDown / rawDown);
                            // Small quick-mode files are dominated by the write-back delay, so quick mode only measures.
                            // Citadel waits half a second before each upload on purpose, whatever its size (1000 MB: 97% of raw).
                            double steadyUp = size / (size / drvUp - 0.5);
                            text += string.Format("; without the half second before each upload {0} ({1:0}%)", MBs(steadyUp), 100 * steadyUp / rawUp);
                            mgr.StatusChanged -= note;
                            // If it is slow, this says whether something went wrong on the way or it was slow throughout.
                            lock (states) text += "; failed first " + again + ", states " + string.Join("+", states) + ", logins " + (m.S.Proxy.Stats.PasswordCommands - logins) + ", upload MB/s over time " + string.Join(" ", curve);
                            if (!quick) Check(steadyUp >= 0.6 * rawUp && drvDown >= 0.6 * rawDown, "below 60% of baseline. " + text);
                            return text;
                        }
                    });
        }

        /// <summary>Reads a file through the drive on a background thread until cancelled.</summary>
        static Thread ReadInBackground(string path, CancellationTokenSource stop)
        {
            var token = stop.Token;
            var t = new Thread(() =>
            {
                try
                {
                    var b = new byte[1 << 17];
                    using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, FileOptions.SequentialScan))
                        while (!token.IsCancellationRequested && f.Read(b, 0, b.Length) > 0) { }
                }
                catch { }
            }) { IsBackground = true };
            t.Start();
            return t;
        }

        static void CheckRate(double got, long limit, string what)
        {
            Check(got > 0.8 * limit && got < 1.2 * limit, what + " " + MBs(got) + " with limit " + MBs(limit) + " (" + (100 * got / limit).ToString("0") + "%)");
        }

        static double DownloadRate(Mount m, long limit, double seconds)
        {
            string name = "lim" + Guid.NewGuid().ToString("N").Substring(0, 6);
            WriteRandom(m.H(name), (long)(limit * (seconds + 15)));   // never read before, so not in any cache
            Until(() => File.Exists(m.D(name)), 30, "listed");
            using (var stop = new CancellationTokenSource())
            {
                long before = Interlocked.Read(ref m.S.Proxy.Stats.Down);
                var t = ReadInBackground(m.D(name), stop);
                Until(() => Interlocked.Read(ref m.S.Proxy.Stats.Down) - before > 128 * 1024, 30, "download starts");
                Thread.Sleep(2000);
                double r = Rate(() => Interlocked.Read(ref m.S.Proxy.Stats.Down), seconds);
                stop.Cancel();
                t.Join(20000);
                return r;
            }
        }

        static void Limits()
        {
            foreach (var kind in new[] { "sftp", "ftps-explicit" })
            {
                Test("limit.download." + kind, 200, () =>
                {
                    using (var m = new Mount(kind, c => c.DownloadLimit = 2 * MB))
                    {
                        double r = DownloadRate(m, 2 * MB, 12);
                        CheckRate(r, 2 * MB, "download measured on the wire");
                        return MBs(r) + " over 12 s, limit 2.00 MB/s";
                    }
                });
                Test("limit.upload." + kind, 200, () =>
                {
                    using (var m = new Mount(kind, c => c.UploadLimit = MB))
                    {
                        string local = Path.Combine(work, "lu.bin"), hash = WriteRandom(local, 20 * MB);
                        long before = m.S.Proxy.Stats.Up;
                        File.Copy(local, m.D("lu.bin"));
                        Until(() => Interlocked.Read(ref m.S.Proxy.Stats.Up) - before > 256 * 1024, 60, "upload starts");
                        Thread.Sleep(2000);
                        double r = Rate(() => Interlocked.Read(ref m.S.Proxy.Stats.Up), 12);
                        CheckRate(r, MB, "upload measured server side");
                        double rest = OnServer(m.H("lu.bin"), 20 * MB, hash, 60);
                        return MBs(r) + " over 12 s, limit 1.00 MB/s; file intact after " + rest.ToString("0") + " s more";
                    }
                });
                Test("limit.live_change." + kind, 300, () =>
                {
                    using (var m = new Mount(kind))
                    {
                        Action<long, long> set = (d, u) => Check(mgr.SetLimitsAsync(m.C.Id, d, u).Wait(10000), "SetLimitsAsync hung");
                        string local = Path.Combine(work, "lv.bin"), hash = WriteRandom(local, 60 * MB);
                        set(0, MB);
                        long before = m.S.Proxy.Stats.Up;
                        File.Copy(local, m.D("lv.bin"));
                        Until(() => Interlocked.Read(ref m.S.Proxy.Stats.Up) - before > 256 * 1024, 60, "upload starts");
                        Thread.Sleep(2000);
                        double slow = Rate(() => Interlocked.Read(ref m.S.Proxy.Stats.Up), 10);
                        set(0, 3 * MB);
                        Thread.Sleep(2000);
                        double fast = Rate(() => Interlocked.Read(ref m.S.Proxy.Stats.Up), 10);
                        Check(mgr.GetStatus(m.C.Id).State == DriveState.Connected, "not Connected after live change (remounted?)");
                        CheckRate(slow, MB, "upload before change");
                        CheckRate(fast, 3 * MB, "upload after live change");
                        set(0, 0);
                        OnServer(m.H("lv.bin"), 60 * MB, hash, 60);
                        set(MB, 0);
                        double d1 = DownloadRate(m, MB, 10);
                        set(3 * MB, 0);
                        double d3 = DownloadRate(m, 3 * MB, 10);
                        CheckRate(d1, MB, "download"); CheckRate(d3, 3 * MB, "download after live change");
                        return "upload " + MBs(slow) + " -> " + MBs(fast) + " (limits 1 -> 3), download " + MBs(d1) + " -> " + MBs(d3);
                    }
                });
            }
        }

        static void Security()
        {
            foreach (var kind in new[] { "sftp", "ftps-explicit" })
                Test("auth.wrong_password." + kind, 150, () =>
                {
                    var dm = Mgr;
                    var s = Srv(kind);
                    var c = Config(s);
                    Pin(c);
                    c.Password = "wrong-" + Tools.RandomSecret();
                    c.DriveLetter = FreeLetter();
                    int before = s.Proxy.Stats.Connections;
                    connected.Add(c);
                    var sw = Stopwatch.StartNew();
                    mgr.ConnectAsync(c);
                    var st = WaitState(c.Id, 60, DriveState.Error, DriveState.Connected);
                    double took = sw.Elapsed.TotalSeconds;
                    int atError = s.Proxy.Stats.Connections - before;
                    Thread.Sleep(10000);
                    int after = s.Proxy.Stats.Connections - before - atError;
                    Disconnect(c);
                    string text = "Error in " + took.ToString("0.0") + " s after " + atError + " connection(s), " + after + " more in next 10 s; message: " + st.Message;
                    Check(st.State == DriveState.Error, "state " + st.State + ": " + st.Message);
                    Check(took <= 15 && atError <= 3 && after == 0, text);
                    return text;
                });
            Test("security.changed_host_key_refused", 150, () =>
            {
                var dm = Mgr;
                var s = (SftpServer)Srv("sftp");
                var c = Config(s);
                Pin(c);
                Connect(c);
                Disconnect(c);
                s.Stop(); s.NewHostKey(); s.Start();
                var r = TestServer(c);
                c.DriveLetter = FreeLetter();
                connected.Add(c);
                mgr.ConnectAsync(c);
                var st = WaitState(c.Id, 40, DriveState.Error, DriveState.Connected);
                bool mounted = st.State == DriveState.Connected;
                Disconnect(c); mgr.DeleteCache(c.Id);
                Check(!r.Ok && r.HostKeyChanged, "TestAsync Ok=" + r.Ok + " HostKeyChanged=" + r.HostKeyChanged + " " + r.Message);
                Check(!mounted && st.State == DriveState.Error, "ConnectAsync with old pinned key ended " + st.State + ": " + st.Message);
                return "TestAsync flags change; connect -> Error: " + st.Message;
            });
            foreach (var kind in new[] { "ftps-explicit", "ftps-implicit" })
                Test("security.untrusted_cert." + kind, 150, () =>
                {
                    var dm = Mgr;
                    var s = Srv(kind);
                    var c = Config(s);
                    c.AllowUntrustedCertificate = false;
                    int sent = s.Proxy.Stats.PasswordCommands;
                    var r = TestServer(c);
                    c.DriveLetter = FreeLetter();
                    connected.Add(c);
                    mgr.ConnectAsync(c);
                    var st = WaitState(c.Id, 40, DriveState.Error, DriveState.Connected);
                    Disconnect(c);
                    Check(!r.Ok && r.CertificateUntrusted, "TestAsync Ok=" + r.Ok + " CertificateUntrusted=" + r.CertificateUntrusted + " " + r.Message);
                    Check(st.State == DriveState.Error, "connect with untrusted cert ended " + st.State);
                    // "Allow" without a pinned certificate must not mean "accept anything".
                    c.AllowUntrustedCertificate = true;
                    c.DriveLetter = FreeLetter(); connected.Add(c);
                    mgr.ConnectAsync(c);
                    var st2 = WaitState(c.Id, 40, DriveState.Error, DriveState.Connected);
                    Disconnect(c);
                    Check(st2.State == DriveState.Error, "AllowUntrustedCertificate with no pinned certificate connected");
                    Check(s.Proxy.Stats.PasswordCommands == sent, "password was sent to an unverified server");
                    Pin(c);
                    Connect(c); Disconnect(c); mgr.DeleteCache(c.Id);
                    return "refused when untrusted and when allowed without a pin (" + r.Message + "); accepted once pinned";
                });
            foreach (var kind in new[] { "sftp", "ftps-explicit" })
                Test("readonly." + kind, 120, () =>
                {
                    using (var m = new Mount(kind, c => c.ReadOnly = true))
                    {
                        Check(File.ReadAllText(m.D("marker.txt")) == "marker", "cannot read");
                        var allowed = new List<string>();
                        Action<string, Action> no = (n, a) => { try { a(); allowed.Add(n); } catch (IOException) { } catch (UnauthorizedAccessException) { } };
                        no("create", () => File.WriteAllText(m.D("new.txt"), "x"));
                        no("overwrite", () => File.WriteAllText(m.D("marker.txt"), "changed"));
                        no("delete", () => File.Delete(m.D("marker.txt")));
                        no("rename", () => File.Move(m.D("marker.txt"), m.D("m2.txt")));
                        no("mkdir", () => Directory.CreateDirectory(m.D("dir")));
                        Thread.Sleep(8000);
                        Check(File.Exists(m.H("marker.txt")) && File.ReadAllText(m.H("marker.txt")) == "marker" && Directory.GetFileSystemEntries(m.ServerDir).Length == 1,
                            "server was modified; allowed on drive: " + string.Join(",", allowed));
                        Check(allowed.Count == 0, "drive accepted: " + string.Join(",", allowed));
                        return "create, overwrite, delete, rename, mkdir refused; server unchanged";
                    }
                });
            if (mgr != null) DisconnectLeftovers();
        }

        static string Bounded(Func<string> op, int seconds)
        {
            var sw = Stopwatch.StartNew();
            var t = Task.Factory.StartNew(() => { try { return op(); } catch (Exception e) { return e.GetType().Name; } }, TaskCreationOptions.LongRunning);
            Check(t.Wait(seconds * 1000), "operation still hung after " + seconds + " s");
            return t.Result + " after " + sw.Elapsed.TotalSeconds.ToString("0.0") + " s";
        }

        static void Resilience()
        {
            foreach (var kind in new[] { "sftp", "ftps-explicit" })
            {
                Test("resilience.server_restart." + kind, 300, () =>
                {
                    using (var m = new Mount(kind))
                    {
                        Directory.CreateDirectory(m.H("later"));
                        Directory.GetFiles(m.Dir);
                        m.S.Stop();
                        string during = Bounded(() => Directory.GetFileSystemEntries(m.D("later")).Length + " entries", 60);
                        string state = mgr.GetStatus(m.C.Id).State.ToString();
                        m.S.Start();
                        File.WriteAllText(m.H("after.txt"), "back");
                        double read = Until(() => File.ReadAllText(m.D("after.txt")) == "back", 90, "read after server returned");
                        File.WriteAllText(m.D("w.txt"), "written after");
                        Until(() => File.ReadAllText(m.H("w.txt")) == "written after", 60, "write after server returned");
                        var st = WaitState(m.C.Id, 30, DriveState.Connected);
                        Check(st.State == DriveState.Connected, "state stays " + st.State);
                        return "while down: listing " + during + ", state " + state + "; readable " + read.ToString("0.0") + " s after restart";
                    }
                });
                Test("resilience.blackhole." + kind, 400, () =>
                {
                    using (var m = new Mount(kind))
                    {
                        Directory.CreateDirectory(m.H("never-listed"));
                        File.WriteAllText(m.H("never-listed\\z.txt"), "z");
                        Directory.GetFiles(m.Dir);
                        m.S.Proxy.Blackhole = true;
                        Thread.Sleep(4000);
                        string cached = Bounded(() => Directory.GetFiles(m.Dir).Length + " files", 60);
                        string fresh = Bounded(() => Directory.GetFiles(m.D("never-listed")).Length + " files", 60);
                        string state = mgr.GetStatus(m.C.Id).State.ToString();
                        m.S.Proxy.Blackhole = false;
                        double back = Until(() => File.ReadAllText(m.D("never-listed\\z.txt")) == "z", 90, "recovers after the link returns");
                        return "listed folder: " + cached + "; unlisted folder: " + fresh + "; state " + state + "; recovered in " + back.ToString("0.0") + " s";
                    }
                });
                Test("resilience.pending_uploads." + kind, 300, () =>
                {
                    using (var m = new Mount(kind, c => c.UploadLimit = 100 * 1024))
                    {
                        string local = Path.Combine(work, "pu.bin"), hash = WriteRandom(local, 4 * MB);
                        File.Copy(local, m.D("pu.bin"));
                        File.WriteAllText(m.D("pu2.txt"), "second pending");
                        Thread.Sleep(5000);
                        int pending = mgr.GetStatus(m.C.Id).PendingUploads;
                        Check(!File.Exists(m.H("pu.bin")) || new FileInfo(m.H("pu.bin")).Length < 4 * MB, "upload already complete; test not meaningful");
                        Disconnect(m.C);
                        Thread.Sleep(3000);
                        Check(!File.Exists(m.H("pu.bin")) || new FileInfo(m.H("pu.bin")).Length < 4 * MB, "complete on server while disconnected");
                        m.C.UploadLimit = 0;
                        Connect(m.C);
                        double s = OnServer(m.H("pu.bin"), 4 * MB, hash, 150);
                        Until(() => File.ReadAllText(m.H("pu2.txt")) == "second pending", 30, "second file uploaded");
                        Check(pending > 0, "PendingUploads was 0 while uploads were pending");
                        return "PendingUploads=" + pending + " at disconnect; both intact " + s.ToString("0.0") + " s after reconnect";
                    }
                });
            }
            if (mgr != null) DisconnectLeftovers();
        }

        /// <summary>What Explorer's own "This PC" shows, which is not the same as the drives that exist.</summary>
        static List<string> ExplorerDrives()
        {
            var r = new List<string>();
            var t = new Thread(() =>
            {
                dynamic sh = Activator.CreateInstance(Type.GetTypeFromProgID("Shell.Application"));
                foreach (dynamic w in sh.Windows())
                    try { if (((string)w.Document.Folder.Self.Path).Contains("20D04FE0")) foreach (dynamic i in w.Document.Folder.Items()) r.Add(((string)i.Path).ToUpperInvariant()); }
                    catch (Exception) { }
            });
            t.SetApartmentState(ApartmentState.STA); t.Start(); t.Join(20000);
            return r;
        }

        /// <summary>Other programs fetch files in more ways than Explorer does. However they do it, the speed is
        /// shown and nothing stays on this PC's disk.</summary>
        static void CitadelMountPause(int ms) { Citadel.Mount.PauseBeforeWipe = ms; }
        static void OtherPrograms()
        {
            foreach (var kind in new[] { "sftp", "ftps-explicit" })
                Test("programs.speed_shown_right_after_a_small_read." + kind, 200, () =>
                {
                    using (var m = new Mount(kind, c => c.DownloadLimit = 20 * MB))
                    {
                        WriteRandom(m.H("big.bin"), 100 * MB); File.WriteAllText(m.H("small.txt"), "small");
                        Until(() => File.Exists(m.D("big.bin")) && File.Exists(m.D("small.txt")), 30, "the files show up");
                        CitadelMountPause(900);
                        try
                        {
                            File.ReadAllText(m.D("small.txt")); Thread.Sleep(1300); // the history is about to be wiped
                            string to = Path.Combine(work, "right-after.bin"); var copy = Task.Run(() => File.Copy(m.D("big.bin"), to, true));
                            int looks = 0, zero = 0; Thread.Sleep(2500);
                            while (!copy.Wait(200)) { looks++; if (mgr.GetStatus(m.C.Id).DownloadBytesPerSec < MB) zero++; }
                            File.Delete(to);
                            Check(looks > 3 && zero <= looks / 3, "speed shown as 0 in " + zero + " of " + looks + " looks during a copy");
                            return "shown in " + (looks - zero) + " of " + looks + " looks";
                        }
                        finally { CitadelMountPause(0); }
                    }
                });
            foreach (var kind in new[] { "sftp", "ftps-explicit" })
                foreach (var how in new[] { "copy", "move", "opened_for_writing" })
                    foreach (int delay in new[] { 0, 20 })
                        Test("programs." + how + (delay > 0 ? ".far." : ".near.") + kind, 200, () =>
                        {
                            var server = Srv(kind); server.Proxy.DelayMs = delay;
                            using (var m = new Mount(kind, c => c.DownloadLimit = 40 * MB))
                            {
                                long size = 300 * MB; string hash = WriteRandom(m.H("f.bin"), size), to = Path.Combine(work, "prog.bin"), id = m.C.Id;
                                Until(() => File.Exists(m.D("f.bin")), 30, "the file shows up");
                                File.Delete(to);
                                double peak = 0; long held = 0; int looks = 0, zero = 0; bool stop = false; string trouble = null;
                                var watch = new Thread(() =>
                                {
                                    while (!stop)
                                    {
                                        double v = mgr.GetStatus(id).DownloadBytesPerSec; looks++; if (v == 0) zero++; peak = Math.Max(peak, v);
                                        try { held = Math.Max(held, HeldOnDisk(Paths.CacheDir(id))); } catch (Exception e) { trouble = e.GetType().Name + ": " + e.Message; }
                                        Thread.Sleep(250);
                                    }
                                }) { IsBackground = true };
                                watch.Start();
                                var sw = Stopwatch.StartNew();
                                if (how == "copy") File.Copy(m.D("f.bin"), to);
                                else if (how == "move") Check(MoveFileEx(m.D("f.bin"), to, 2), "move failed: " + Marshal.GetLastWin32Error());
                                else using (var f = new FileStream(m.D("f.bin"), FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite)) using (var o = File.Create(to)) f.CopyTo(o, 1 << 20);
                                double took = sw.Elapsed.TotalSeconds; stop = true; watch.Join(); Check(trouble == null, "could not look at the disk: " + trouble);
                                Check(Hash(to) == hash, "arrived damaged"); File.Delete(to);
                                string saw = took.ToString("0.0") + " s, shown peak " + (peak / MB).ToString("0.0") + " MB/s, 0 in " + zero + " of " + looks + " looks, held on disk " + held / MB + " MB";
                                Check(peak > 5 * MB && zero < looks / 2, "speed not shown: " + saw);
                                // The ordinary rclone stores all of a file opened with the right to change it. Windows opens it like that to move it.
                                Check(held < MB, "stored on this PC: " + saw);
                                return saw;
                            }
                        });
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool MoveFileEx(string a, string b, int flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern uint GetCompressedFileSizeW(string n, out uint high);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string p, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr t);
        [DllImport("kernel32.dll")] static extern bool FlushFileBuffers(Microsoft.Win32.SafeHandles.SafeFileHandle h);
        /// <summary>Space really used, which for a half-filled file is less than its size. Files may vanish while we look.</summary>
        static long HeldOnDisk(string dir)
        {
            long sum = 0; dir = dir.StartsWith(@"\\?\") ? dir : @"\\?\" + Path.GetFullPath(dir);
            var todo = new Stack<string>(); todo.Push(dir);
            while (todo.Count > 0)
            {
                string d = todo.Pop(); string[] files, dirs;
                try { files = Directory.GetFiles(d); dirs = Directory.GetDirectories(d); } catch (DirectoryNotFoundException) { continue; }
                foreach (string x in dirs) todo.Push(x);
                foreach (string f in files)
                {
                    // Windows only counts what it has written out, so make it do that first.
                    using (var o = CreateFileW(f, 0x40000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero)) if (!o.IsInvalid) FlushFileBuffers(o);
                    uint h, l = GetCompressedFileSizeW(f, out h); if (l != 0xFFFFFFFF) sum += ((long)h << 32) + l;
                }
            }
            return sum;
        }

        static void ServerLimits()
        {
            Test("resilience.server_allows_few_logins.ftps-explicit", 300, () =>
            {
                var said = new List<string>(); Action<string, DriveStatus> note = (id, s) => { lock (said) said.Add(s.State.ToString()); };
                using (var m = new Mount("ftps-explicit"))
                {
                    var names = Enumerable.Range(0, 8).Select(i => "f" + i + ".bin").ToArray();
                    var hashes = names.Select(n => WriteRandom(m.H(n), 12 * MB)).ToArray();
                    Until(() => Directory.GetFiles(m.Dir).Length == 9, 30, "the files show up");
                    int before = m.S.Proxy.Refused;
                    m.S.Proxy.MaxLogins = 3; mgr.StatusChanged += note;
                    try
                    {
                        for (int round = 0; round < 3; round++)
                            Parallel.For(0, 8, new ParallelOptions { MaxDegreeOfParallelism = 8 }, i =>
                            { string to = Path.Combine(work, "few" + i); File.Copy(m.D(names[i]), to, true); Check(Hash(to) == hashes[i], names[i] + " arrived damaged"); });
                        File.WriteAllText(m.D("up.txt"), "sent"); Until(() => File.ReadAllText(m.H("up.txt")) == "sent", 60, "upload");
                    }
                    finally { mgr.StatusChanged -= note; m.S.Proxy.MaxLogins = 0; }
                    int refused = m.S.Proxy.Refused - before;
                    Check(refused > 0, "the server never refused a login; test not meaningful");
                    lock (said) Check(said.All(x => x == "Connected"), "the drive dropped: " + string.Join(",", said.Distinct()));
                    return "24 copies intact with 3 logins allowed; " + refused + " refused, drive stayed connected";
                }
            });
            Test("cleanup.explorer_forgets_closed_drives", 200, () =>
            {
                string letter, key = @"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2"; bool shown;
                using (var m = new Mount("sftp"))
                {
                    letter = m.C.DriveLetter.Substring(0, 1) + ":\\";
                    shown = ExplorerDrives().Count > 0;
                    if (shown) Until(() => ExplorerDrives().Contains(letter), 20, "Explorer shows the drive");
                }
                DisconnectLeftovers();
                Check(!Directory.Exists(letter), "the drive is still there");
                if (shown) Until(() => !ExplorerDrives().Contains(letter), 10, "Explorer drops the drive");
                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(key))
                    Check(!k.GetSubKeyNames().Any(n => n.StartsWith("##Citadel#lab-sftp", StringComparison.OrdinalIgnoreCase)), "Explorer's list of names still has it");
                return shown ? "gone from the open This PC window and from the list of names" : "gone from the list of names (no This PC window was open to look at)";
            });
        }

        static List<string> EngineRclones()
        {
            var list = new List<string>();
            foreach (var pid in Job.Pids())
            {
                lock (Tools.LabPids) if (Tools.LabPids.Contains(pid)) continue;
                try { var p = Process.GetProcessById(pid); if (!p.HasExited && p.ProcessName.IndexOf("rclone", StringComparison.OrdinalIgnoreCase) >= 0) list.Add("pid " + pid); }
                catch (ArgumentException) { }
                catch (InvalidOperationException) { }
            }
            return list;
        }

        static void DisposeTest()
        {
            Test("cleanup.dispose_leaves_nothing", 180, () =>
            {
                var a = new Mount("sftp"); var b = new Mount("ftps-explicit");
                File.WriteAllText(a.D("last.txt"), "x");
                int running = EngineRclones().Count;
                Check(running > 0, "no engine rclone process found before Dispose; detection broken");
                var t = Task.Run(() => mgr.Dispose());
                Check(t.Wait(45000), "Dispose hung over 45 s");
                mgr = null; connected.Clear();
                Thread.Sleep(3000);
                var left = EngineRclones();
                var letters = new[] { a.C.DriveLetter, b.C.DriveLetter }.Where(l => Directory.Exists(l + "\\")).ToList();
                Check(left.Count == 0 && letters.Count == 0, "left over: processes [" + string.Join(",", left) + "] letters [" + string.Join(",", letters) + "]");
                return running + " engine rclone process(es) and both drive letters gone";
            });
        }
    }
}
