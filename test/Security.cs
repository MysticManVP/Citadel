// Security and privacy tests (DESIGN.md "Security and privacy").
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Citadel;

namespace CitadelLab
{
    /// <summary>Unique private strings and a search for them in any stored or transmitted form.</summary>
    sealed class Marks
    {
        readonly Dictionary<string, string> all = new Dictionary<string, string>();
        public void Add(string label, string value) { all[label] = value; }
        public static string New(string tag) { return tag + "Zq" + Guid.NewGuid().ToString("N").Substring(0, 14); }

        // rclone's published "obscure" key (fs/config/obscure); the harness test below verifies it.
        static readonly byte[] ObscureKey = {
            0x9c,0x93,0x5b,0x48,0x73,0x0a,0x55,0x4d,0x6b,0xfd,0x7c,0x63,0xc8,0x86,0xa9,0x2b,
            0xd3,0x90,0x19,0x8e,0xb8,0x12,0x8a,0xfb,0xf4,0xde,0x16,0x2b,0x8b,0x95,0xf6,0x38 };

        static string Reveal(string token)
        {
            if (token.Length % 4 == 1) return "";
            var raw = Convert.FromBase64String(token.Replace('-', '+').Replace('_', '/') + new string('=', (4 - token.Length % 4) % 4));
            if (raw.Length <= 16) return "";
            var ctr = new byte[16]; Array.Copy(raw, ctr, 16);
            var plain = new byte[raw.Length - 16];
            using (var aes = new AesManaged { Mode = CipherMode.ECB, Padding = PaddingMode.None, Key = ObscureKey })
            using (var enc = aes.CreateEncryptor())
            {
                var ks = new byte[16];
                for (int i = 0; i < plain.Length; i++)
                {
                    if (i % 16 == 0)
                    {
                        enc.TransformBlock(ctr, 0, 16, ks, 0);
                        for (int j = 15; j >= 0 && ++ctr[j] == 0; j--) { }
                    }
                    plain[i] = (byte)(raw[16 + i] ^ ks[i % 16]);
                }
            }
            return Encoding.UTF8.GetString(plain);
        }

        /// <summary>Label of the first marker present (ASCII/UTF-8, UTF-16 or rclone-obscured), or null.</summary>
        public string In(byte[] data) { return In(data, data.Length); }
        public string In(byte[] data, int count)
        {
            string one = Encoding.GetEncoding(28591).GetString(data, 0, count);
            string two = one.IndexOf('\0') >= 0 ? one.Replace("\0", "") : one;   // UTF-16 of ASCII text
            foreach (var kv in all)
                if (one.IndexOf(kv.Value, StringComparison.Ordinal) >= 0 || two.IndexOf(kv.Value, StringComparison.Ordinal) >= 0)
                    return kv.Key;
            if (count < (2 << 20))
                foreach (Match m in Regex.Matches(two, @"[A-Za-z0-9_\-]{30,200}"))
                {
                    string p = Reveal(m.Value);
                    foreach (var kv in all) if (p == kv.Value) return kv.Key + " (rclone obscured)";
                }
            return null;
        }
        public string In(string text) { return In(Encoding.UTF8.GetBytes(text ?? "")); }

        /// <summary>Like In, for a file of any size, read in overlapping blocks.</summary>
        public string InFile(string path)
        {
            using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                var b = new byte[1 << 20];
                int keep = 0, n;
                while ((n = f.Read(b, keep, b.Length - keep)) > 0)
                {
                    string hit = In(b, keep + n);
                    if (hit != null) return hit;
                    int total = keep + n;
                    keep = Math.Min(512, total);
                    Buffer.BlockCopy(b, total - keep, b, 0, keep);
                }
            }
            return null;
        }
    }

    static partial class TestLab
    {
        static void SecurityAndPrivacy()
        {
            Test("harness.scanner_finds_encodings", 30, () =>
            {
                string secret = "mk" + Guid.NewGuid().ToString("N");
                var found = new Marks(); found.Add("secret", secret);
                string hit = found.In(Encoding.ASCII.GetBytes("pass = " + Tools.Obscure(secret) + "\n"));
                Check(hit == "secret (rclone obscured)", "scanner did not find an obscured secret: " + hit);
                Check(found.In(Encoding.Unicode.GetBytes("x" + secret)) == "secret", "UTF-16 not found");
                return "scanner finds plain, UTF-16 and rclone-obscured forms";
            });
            LeakScan("sftp-password", "sftp", false);
            LeakScan("sftp-keyfile", "sftp", true);
            LeakScan("ftps-explicit", "ftps-explicit", false);
            HoldingWipeTests();
            NoRecordsTests();
            TrustAndIntegrityTests();
            WireTests();
            ChangedIdentity();
            ControlApi();
            Connections();
            if (mgr != null) DisconnectLeftovers();
        }

        static readonly DateTime Ever = new DateTime(1980, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        /// <summary>Every marker found in file names or contents below the roots, among files touched since the given time.</summary>
        static List<string> Scan(Marks marks, DateTime since, Func<string, bool> allowed, out int files, params string[] roots)
        {
            var hits = new List<string>(); files = 0;
            foreach (var root in roots)
            {
                var todo = new Stack<string>(); todo.Push(root.TrimEnd('\\'));
                while (todo.Count > 0)
                {
                    string dir = todo.Pop();
                    string[] entries;
                    try { entries = Directory.GetFileSystemEntries(dir); } catch { continue; }
                    foreach (var e in entries)
                    {
                        try
                        {
                            var attr = File.GetAttributes(e);
                            if ((attr & FileAttributes.ReparsePoint) != 0) continue;
                            bool isFile = (attr & FileAttributes.Directory) == 0;
                            // Claude's own session folder under %TEMP% holds this harness's transcripts, not product output.
                            // citadel-lab is the lab's own short path to its server files.
                            var leaf = Path.GetFileName(e);
                            if (!isFile && !leaf.Equals("claude", StringComparison.OrdinalIgnoreCase) && !leaf.Equals("citadel-lab", StringComparison.OrdinalIgnoreCase)) todo.Push(e);
                            var info = new FileInfo(e);
                            if (info.LastWriteTimeUtc < since && info.CreationTimeUtc < since) continue;
                            if (allowed(e) || e.Equals(Paths.EngineExe, StringComparison.OrdinalIgnoreCase)) continue;
                            string inName = marks.In(e.Substring(root.TrimEnd('\\').Length));
                            if (inName != null) hits.Add(inName + " in a path name (" + Where(e) + ")");
                            if (!isFile || info.Length > (300L << 20)) continue;
                            files++;
                            string inData = marks.InFile(e);
                            if (inData != null) hits.Add(inData + " inside " + Where(e));
                        }
                        catch (IOException) { }
                        catch (UnauthorizedAccessException) { }
                    }
                }
            }
            return hits.Distinct().ToList();
        }

        static string Where(string path)
        {
            string rel = path.StartsWith(Paths.DataRoot, StringComparison.OrdinalIgnoreCase) ? "DATA" + path.Substring(Paths.DataRoot.Length) : path;
            return rel.Length > 100 ? rel.Substring(0, 45) + "..." + rel.Substring(rel.Length - 50) : rel;
        }

        // DESIGN.md allows names in servers.json and the pin files.
        static bool IsPinFile(string path)
        {
            return path.StartsWith(Path.Combine(Paths.DataRoot, "hostkeys"), StringComparison.OrdinalIgnoreCase) || path.Equals(Paths.ConfigFile, StringComparison.OrdinalIgnoreCase);
        }

        static Dictionary<int, string> EngineCommandLines()
        {
            var d = new Dictionary<int, string>();
            foreach (var pid in Job.Pids())
            {
                lock (Tools.LabPids) if (Tools.LabPids.Contains(pid)) continue;
                if (pid == Process.GetCurrentProcess().Id) continue;
                using (var q = new ManagementObjectSearcher("SELECT Name, CommandLine FROM Win32_Process WHERE ProcessId=" + pid))
                    foreach (ManagementObject o in q.Get())
                        if (!string.Equals((string)o["Name"], "conhost.exe", StringComparison.OrdinalIgnoreCase)) d[pid] = (string)o["CommandLine"] ?? "";
            }
            return d;
        }

        static void NewManager()
        {
            if (mgr != null) { Check(Task.Run(() => mgr.Dispose()).Wait(45000), "Dispose hung"); mgr = null; }
            connected.Clear();
        }

        // ---------------------------------------------------------------- leak scan

        static void LeakScan(string label, string kind, bool keyfile)
        {
            Test("privacy.leak_scan." + label, 300, () =>
            {
                var dm = Mgr;
                var marks = new Marks();
                string user = Marks.New("usr"), pass = Marks.New("pw"), name = Marks.New("srv"), fileName = Marks.New("fn"), folder = Marks.New("dir"),
                    content = Marks.New("data"), passphrase = Marks.New("phr");
                // A loopback address used by nothing else stands in for a private host name.
                var rnd = new Random();
                var ip = IPAddress.Parse("127." + rnd.Next(20, 250) + "." + rnd.Next(20, 250) + "." + rnd.Next(20, 250));
                marks.Add("user", user); marks.Add("password", pass); marks.Add("server name", name); marks.Add("file name", fileName);
                marks.Add("folder name", folder); marks.Add("file content", content);
                string keyPath = "";
                if (keyfile)
                {
                    marks.Add("key passphrase", passphrase);
                    string keyName = Marks.New("key"); marks.Add("key file path", keyName);
                    keyPath = Path.Combine(work, keyName);
                    string o;
                    Check(Tools.Run(Path.Combine(Tools.SshDir, "ssh-keygen.exe"), "-q -t ed25519 -N " + passphrase + " -f \"" + keyPath + "\"", out o) == 0, "ssh-keygen: " + o);
                }
                Server s;
                if (kind == "sftp") { s = new SftpServer(work, user, pass, keyfile ? File.ReadAllText(keyPath + ".pub") : "", ip); marks.Add("host", ip.ToString()); }
                else s = new FtpsServer(work, true, user, pass);
                using (s)
                {
                    Directory.CreateDirectory(Path.Combine(s.Root, folder));
                    File.WriteAllText(Path.Combine(s.Root, folder, fileName + "-srv.txt"), content + " from server");
                    var c = Config(s, folder);
                    c.Name = name;
                    if (kind == "sftp") c.Host = ip.ToString();
                    if (keyfile) { c.Auth = AuthKind.KeyFile; c.KeyFile = keyPath; c.KeyPassphrase = passphrase; c.Password = ""; }
                    var since = DateTime.UtcNow.AddSeconds(-2);
                    var messages = new List<string>();
                    Action<string, DriveStatus> onStatus = (id, st) => { lock (messages) messages.Add(st.Message); };
                    mgr.StatusChanged += onStatus;
                    var cmdHits = new List<string>();
                    try
                    {
                        Pin(c);
                        var drive = Connect(c);
                        Check(File.ReadAllText(drive + fileName + "-srv.txt") == content + " from server", "read failed");
                        File.WriteAllText(drive + fileName + "-up.txt", content + " uploaded");
                        Until(() => File.ReadAllText(Path.Combine(s.Root, folder, fileName + "-up.txt")) == content + " uploaded", 60, "upload");
                        Directory.CreateDirectory(drive + folder + "-sub");
                        var lines = EngineCommandLines();
                        Check(lines.Count > 0, "no engine process found to inspect");
                        foreach (var kv in lines) { var h = marks.In(kv.Value); if (h != null) cmdHits.Add(h + " on the command line of pid " + kv.Key); }
                        Until(() => mgr.GetStatus(c.Id).PendingUploads == 0, 60, "no pending uploads");
                        Disconnect(c);
                        Thread.Sleep(3000);
                        int n1, n2;
                        var realTemp = Path.GetTempPath();
                        var hits = Scan(marks, since, IsPinFile, out n1, Paths.DataRoot, realTemp);
                        NewManager();
                        Thread.Sleep(2000);
                        hits = hits.Concat(Scan(marks, since, IsPinFile, out n2, Paths.DataRoot, realTemp)).Distinct().ToList();
                        lock (messages)
                            if (messages.Any(m => m != null && (m.Contains(pass) || m.Contains(passphrase)))) hits.Add("secret in a status message");
                        hits.AddRange(cmdHits);
                        Check(hits.Count == 0, hits.Count + " leak(s): " + string.Join("; ", hits.Take(12)));
                        return "no marker on " + lines.Count + " engine command line(s) or in " + n2 + " files under CITADEL_DATA and new %TEMP% files (pin files excluded, as DESIGN allows)";
                    }
                    finally { if (mgr != null) mgr.StatusChanged -= onStatus; }
                }
            });
        }

        // ---------------------------------------------------------------- holding files after disconnect / quit / crash

        static void HoldingWipeTests()
        {
            foreach (var how in new[] { "disconnect", "dispose", "crash" })
                Test("privacy.holding_wiped_after_" + how, 400, () =>
                {
                    var dm = Mgr;
                    var s = Srv("sftp");
                    var clean = new Marks(); var pend = new Marks();
                    string cleanData = Marks.New("cleandata"), cleanName = Marks.New("cleanfile"), pendData = Marks.New("pending");
                    clean.Add("uploaded/downloaded content", cleanData); clean.Add("uploaded/downloaded file name", cleanName);
                    pend.Add("pending content", pendData);
                    string dirName = "holding-" + how;
                    string dir = Path.Combine(s.Root, dirName);
                    Directory.CreateDirectory(dir);
                    File.WriteAllText(Path.Combine(dir, cleanName + "-down"), cleanData);
                    // Large enough that it cannot finish at the upload limit before the interruption.
                    var big = new byte[2 << 20];
                    var line = Encoding.ASCII.GetBytes(pendData + "\n");
                    for (int i = 0; i < big.Length; i++) big[i] = line[i % line.Length];

                    var c = Config(s, dirName);
                    Pin(c);
                    c.DriveLetter = FreeLetter();
                    string note = "";
                    if (how == "crash") note = CrashAfterWriting(c, cleanName, cleanData, big);
                    else
                    {
                        var drive = Connect(c);
                        Check(File.ReadAllText(drive + cleanName + "-down") == cleanData, "read failed");
                        File.WriteAllText(drive + cleanName + "-up", cleanData);
                        Until(() => File.ReadAllText(Path.Combine(dir, cleanName + "-up")) == cleanData, 60, "upload");
                        Until(() => mgr.GetStatus(c.Id).PendingUploads == 0, 30, "idle");
                        Check(mgr.SetLimitsAsync(c.Id, 0, 20 * 1024).Wait(10000), "SetLimitsAsync hung");
                        File.WriteAllBytes(drive + "pending.bin", big);
                        Thread.Sleep(3000);
                        if (how == "disconnect") Disconnect(c);
                        else
                        {
                            NewManager();
                            Until(() => !Directory.Exists(c.DriveLetter + "\\"), 15, "drive gone");
                        }
                        Thread.Sleep(2000);
                    }
                    Func<bool> complete = () => File.Exists(Path.Combine(dir, "pending.bin")) && new FileInfo(Path.Combine(dir, "pending.bin")).Length == big.Length;
                    Check(!complete(), "pending file already complete; test not meaningful" + note);
                    if (how == "crash") { var again = Mgr; Thread.Sleep(8000); }   // "next start"
                    int n;
                    var left = Scan(clean, Ever, IsPinFile, out n, Paths.DataRoot);
                    bool kept = Scan(pend, Ever, p => false, out n, Paths.DataRoot).Count > 0;
                    c.UploadLimit = 0;
                    Connect(c);
                    bool intact = false;
                    try { Until(() => complete() && File.ReadAllBytes(Path.Combine(dir, "pending.bin")).SequenceEqual(big), 90, "pending upload arrives intact"); intact = true; }
                    catch (Fail) { }
                    Disconnect(c); mgr.DeleteCache(c.Id);
                    Check(left.Count == 0, "uploaded/read data left on disk: " + string.Join("; ", left.Take(8)) + "; pending file " + (intact ? "arrived intact" : "DID NOT arrive") + note);
                    Check(kept && intact, "pending upload " + (kept ? "was kept" : "was not found in the data folder") + " and " + (intact ? "arrived intact" : "DID NOT arrive intact") + note);
                    return "no uploaded/read content left, pending file kept and arrived intact" + note;
                });
        }

        /// <summary>Run a second copy of the lab as "the app", let it use a drive, then kill it.</summary>
        /// <param name="pendingDir">If given, every file in it is written to the drive and left pending.</param>
        static string CrashAfterWriting(ServerConfig c, string cleanName, string cleanData, byte[] big, string pendingDir = null)
        {
            NewManager();   // only one manager may own the data folder
            string bigFile = Path.Combine(work, "crash-big.bin");
            if (big != null) File.WriteAllBytes(bigFile, big);
            var spec = string.Join("|", c.Id, c.DriveLetter, c.Port.ToString(), c.User, c.Password, c.RemotePath,
                Convert.ToBase64String(Encoding.UTF8.GetBytes(c.PinnedHostKeys)), cleanName, cleanData, bigFile, pendingDir ?? "");
            var before = new HashSet<int>(Job.Pids());
            var psi = new ProcessStartInfo(typeof(TestLab).Assembly.Location) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true };
            psi.EnvironmentVariables["LAB_CHILD"] = spec;
            using (var p = Process.Start(psi))
            {
                string said = null;
                var read = Task.Run(() => said = p.StandardOutput.ReadLine());
                bool ready = read.Wait(150000) && said == "READY";
                try { p.Kill(); p.WaitForExit(10000); } catch (InvalidOperationException) { } catch (System.ComponentModel.Win32Exception) { }
                Check(ready, "crash child failed: " + said);
            }
            Thread.Sleep(3000);
            int orphans = 0;
            foreach (var pid in Job.Pids().Where(x => !before.Contains(x)))
            {
                lock (Tools.LabPids) if (Tools.LabPids.Contains(pid)) continue;
                try { var o = Process.GetProcessById(pid); if (o.ProcessName.Equals("rclone", StringComparison.OrdinalIgnoreCase)) { orphans++; o.Kill(); o.WaitForExit(5000); } }
                catch (ArgumentException) { }
                catch (InvalidOperationException) { }
            }
            return orphans == 0 ? "" : " (note: " + orphans + " engine rclone process(es) OUTLIVED the killed app; the lab killed them)";
        }

        static int CrashChild()
        {
            try
            {
                var v = Environment.GetEnvironmentVariable("LAB_CHILD").Split('|');
                var c = new ServerConfig { Id = v[0], DriveLetter = v[1], Host = "127.0.0.1", Port = int.Parse(v[2]), User = v[3], Password = v[4],
                    RemotePath = v[5], PinnedHostKeys = Encoding.UTF8.GetString(Convert.FromBase64String(v[6])), Name = "lab-crash" };
                var type = typeof(TestLab).Assembly.GetType("Citadel.DriveManager");
                var dm = (IDriveManager)Activator.CreateInstance(type, new object[] { new AppSettings() });
                dm.ConnectAsync(c);
                Until(() => dm.GetStatus(c.Id).State == DriveState.Connected, 45, "connected");
                string drive = c.DriveLetter + "\\";
                if (v[10] != "")
                {
                    dm.SetLimitsAsync(c.Id, 0, 1024).Wait(10000);
                    foreach (var f in Directory.GetFiles(v[10])) File.Copy(f, drive + Path.GetFileName(f), true);
                    Thread.Sleep(5000);
                    Console.WriteLine("READY");
                    Thread.Sleep(Timeout.Infinite);
                }
                File.ReadAllText(drive + v[7] + "-down");
                File.WriteAllText(drive + v[7] + "-up", v[8]);
                Thread.Sleep(2000);
                Until(() => dm.GetStatus(c.Id).PendingUploads == 0, 60, "idle");
                Thread.Sleep(17000);   // past the 15 s a holding file may remain
                dm.SetLimitsAsync(c.Id, 0, 20 * 1024).Wait(10000);
                File.WriteAllBytes(drive + "pending.bin", File.ReadAllBytes(v[9]));
                Thread.Sleep(3000);
                Console.WriteLine("READY");
                Thread.Sleep(Timeout.Infinite);
            }
            catch (Exception e) { Console.WriteLine(e.GetType().Name + ": " + e.Message); }
            return 3;
        }

        // ---------------------------------------------------------------- wire

        static void WireTests()
        {
            foreach (var kind in new[] { "sftp", "ftps-explicit", "ftps-implicit" })
                Test("security.wire_encrypted." + kind, 200, () =>
                {
                    var dm = Mgr;
                    var marks = new Marks();
                    string user = Marks.New("usr"), pass = Marks.New("pw"), fileName = Marks.New("fn"), content = Marks.New("data");
                    marks.Add("user", user); marks.Add("password", pass); marks.Add("file name", fileName); marks.Add("file content", content);
                    using (var s = kind == "sftp" ? (Server)new SftpServer(work, user, pass) : new FtpsServer(work, kind == "ftps-explicit", user, pass))
                    {
                        s.Proxy.Capture = true;
                        File.WriteAllText(Path.Combine(s.Root, fileName + "-srv"), content);
                        var c = Config(s);
                        Pin(c);
                        var drive = Connect(c);
                        Check(Directory.GetFiles(drive).Any(f => f.Contains(fileName)), "listing");
                        Check(File.ReadAllText(drive + fileName + "-srv") == content, "read");
                        File.WriteAllText(drive + fileName + "-up", content);
                        Until(() => File.ReadAllText(Path.Combine(s.Root, fileName + "-up")) == content, 60, "upload");
                        Disconnect(c); mgr.DeleteCache(c.Id);
                        var streams = s.Proxy.Captured();
                        long total = streams.Sum(x => (long)x.Length);
                        Check(streams.Length > 0 && total > 500, "nothing captured");
                        var hits = streams.Select(x => marks.In(x)).Where(x => x != null).Distinct().ToList();
                        Check(hits.Count == 0, "in the clear on the wire: " + string.Join(", ", hits));
                        Check(!streams.Any(x => Regex.IsMatch(Encoding.GetEncoding(28591).GetString(x), @"(?m)^(USER|PASS|STOR|RETR|LIST|MLSD) ")), "FTP commands in the clear");
                        return "no marker in " + total + " captured bytes over " + streams.Length / 2 + " connection(s)";
                    }
                });

            foreach (var proto in new[] { Protocol.FtpsExplicit, Protocol.FtpsImplicit })
                Test("security.plain_ftp_refused." + proto, 150, () =>
                {
                    var dm = Mgr;
                    string dir = Path.Combine(work, "plain-" + proto);
                    Directory.CreateDirectory(Path.Combine(dir, "root"));
                    File.WriteAllText(Path.Combine(dir, "empty.conf"), "");
                    string user = Marks.New("usr"), pass = Marks.New("pw");
                    int port = Tools.FreePort();
                    var server = Tools.Start(Tools.Rclone, "serve ftp \"" + dir + "\\root\" --config \"" + dir + "\\empty.conf\" --addr 127.0.0.1:" + port + " -v",
                        new Dictionary<string, string> { { "RCLONE_USER", user }, { "RCLONE_PASS", pass } }, dir + "\\server.log");
                    try
                    {
                        Tools.WaitListening(port, server, dir + "\\server.log");
                        using (var proxy = new Proxy(port))
                        {
                            proxy.Capture = true;
                            var c = new ServerConfig { Name = "plain", Host = "127.0.0.1", Port = proxy.Port, User = user, Password = pass, Protocol = proto, AllowUntrustedCertificate = true, ConnectAtStart = false };
                            var r = TestServer(c);
                            c.DriveLetter = FreeLetter(); connected.Add(c);
                            mgr.ConnectAsync(c);
                            var st = WaitState(c.Id, 60, DriveState.Error, DriveState.Connected);
                            Disconnect(c);
                            var marks = new Marks(); marks.Add("password", pass); marks.Add("user", user);
                            var wire = proxy.Captured();
                            var hits = wire.Select(x => marks.In(x)).Where(x => x != null).Distinct().ToList();
                            bool commands = wire.Any(x => Regex.IsMatch(Encoding.GetEncoding(28591).GetString(x), @"(?m)^(USER|PASS) "));
                            Check(!r.Ok && st.State == DriveState.Error, "TestAsync Ok=" + r.Ok + ", connect ended " + st.State);
                            Check(hits.Count == 0 && !commands, "credentials sent in the clear: " + string.Join(", ", hits));
                            return "refused, no USER/PASS sent: " + st.Message;
                        }
                    }
                    finally { if (!server.HasExited) server.Kill(); }
                });
        }

        // ---------------------------------------------------------------- changed identity

        static string[] LogLines(string log)
        {
            using (var r = new StreamReader(new FileStream(log, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)))
                return r.ReadToEnd().Split('\n');
        }

        static void ChangedIdentity()
        {
            Test("security.changed_host_key_sends_no_password", 150, () =>
            {
                var dm = Mgr;
                using (var s = new SftpServer(work))
                {
                    var c = Config(s);
                    Pin(c);
                    Connect(c); Disconnect(c); mgr.DeleteCache(c.Id);
                    Check(LogLines(s.Log).Any(l => l.Contains("SSH login from")), "server log does not record logins; check not meaningful");
                    s.Stop(); s.NewHostKey();
                    int mark = LogLines(s.Log).Length - 1;
                    s.Start();
                    var r = TestServer(c);
                    c.DriveLetter = FreeLetter(); connected.Add(c);
                    mgr.ConnectAsync(c);
                    var st = WaitState(c.Id, 40, DriveState.Error, DriveState.Connected);
                    Disconnect(c);
                    Thread.Sleep(1000);
                    var auth = LogLines(s.Log).Skip(mark).Where(l => l.Contains("SSH login from") || Regex.IsMatch(l, "(password|publickey) rejected")).ToList();
                    Check(!r.Ok && r.HostKeyChanged && st.State == DriveState.Error, "TestAsync changed=" + r.HostKeyChanged + " connect " + st.State);
                    Check(auth.Count == 0, "server saw an authentication attempt: " + string.Join(" | ", auth.Take(3)));
                    return "refused; server log shows no authentication attempt";
                }
            });
            foreach (var explicitTls in new[] { true, false })
                Test("security.changed_certificate_refused." + (explicitTls ? "ftps-explicit" : "ftps-implicit"), 150, () =>
                {
                    var dm = Mgr;
                    using (var s = new FtpsServer(work, explicitTls))
                    {
                        var c = Config(s);
                        Pin(c);
                        Connect(c); Disconnect(c); mgr.DeleteCache(c.Id);
                        Check(s.Proxy.Stats.PasswordCommands > 0, "proxy did not see logins; check not meaningful");
                        s.Proxy.Certificate = s.NewCertificate();
                        int before = s.Proxy.Stats.PasswordCommands;
                        var r = TestServer(c);
                        c.DriveLetter = FreeLetter(); connected.Add(c);
                        mgr.ConnectAsync(c);
                        var st = WaitState(c.Id, 40, DriveState.Error, DriveState.Connected);
                        Disconnect(c);
                        int sent = s.Proxy.Stats.PasswordCommands - before;
                        Check(!r.Ok && st.State == DriveState.Error, "TestAsync Ok=" + r.Ok + " connect " + st.State);
                        Check(sent == 0, "PASS was sent " + sent + " time(s) to a server with a changed certificate");
                        Check(r.CertificateChanged, "refused, but TestResult.CertificateChanged is false: " + r.Message);
                        return "refused, CertificateChanged set, no PASS received";
                    }
                });
        }

        // ---------------------------------------------------------------- sockets

        sealed class Sock { public int Pid; public bool Listening; public IPAddress Local, Remote; public int LocalPort, RemotePort; }

        [DllImport("iphlpapi.dll")] static extern int GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int family, int cls, int reserved);

        /// <summary>TCP sockets (IPv4 and IPv6) with owning pid.</summary>
        static List<Sock> Sockets()
        {
            var list = new List<Sock>();
            foreach (int family in new[] { 2, 23 })
            {
                int size = 0;
                GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, 5, 0);
                size += 65536;
                IntPtr buf = Marshal.AllocHGlobal(size);
                try
                {
                    Check(GetExtendedTcpTable(buf, ref size, false, family, 5, 0) == 0, "GetExtendedTcpTable failed");
                    int n = Marshal.ReadInt32(buf), row = family == 2 ? 24 : 56;
                    for (int i = 0; i < n; i++)
                    {
                        var b = new byte[row];
                        Marshal.Copy(buf + 4 + i * row, b, 0, row);
                        var s = new Sock();
                        Func<int, int> port = o => (b[o] << 8) | b[o + 1];
                        Func<int, int, IPAddress> addr = (o, len) => new IPAddress(b.Skip(o).Take(len).ToArray());
                        if (family == 2)
                        {
                            s.Listening = BitConverter.ToInt32(b, 0) == 2;
                            s.Local = addr(4, 4); s.LocalPort = port(8); s.Remote = addr(12, 4); s.RemotePort = port(16); s.Pid = BitConverter.ToInt32(b, 20);
                        }
                        else
                        {
                            s.Local = addr(0, 16); s.LocalPort = port(20); s.Remote = addr(24, 16); s.RemotePort = port(44);
                            s.Listening = BitConverter.ToInt32(b, 48) == 2; s.Pid = BitConverter.ToInt32(b, 52);
                        }
                        list.Add(s);
                    }
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            return list;
        }

        static void ControlApi()
        {
            Test("security.control_api_loopback_and_auth", 150, () =>
            {
                using (var m = new Mount("sftp"))
                {
                    var pids = EngineCommandLines().Keys.ToList();
                    var listeners = Sockets().Where(x => x.Listening && pids.Contains(x.Pid)).ToList();
                    Check(listeners.Count > 0, "no listening socket found for the engine processes");
                    var open = listeners.Where(x => !x.Local.Equals(IPAddress.Loopback)).Select(x => x.Local + ":" + x.LocalPort).ToList();
                    Check(open.Count == 0, "listening beyond 127.0.0.1: " + string.Join(", ", open));
                    var report = new List<string>();
                    foreach (var l in listeners)
                        foreach (var path in new[] { "rc/noop", "core/stats", "config/dump", "metrics", "" })
                            foreach (var auth in new[] { null, "Basic " + Convert.ToBase64String(Encoding.ASCII.GetBytes("admin:wrong")) })
                            {
                                var req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + l.LocalPort + "/" + path);
                                req.Proxy = null; req.Timeout = 5000;
                                req.Method = path == "metrics" || path == "" ? "GET" : "POST";
                                if (req.Method == "POST") req.ContentLength = 0;
                                if (auth != null) req.Headers["Authorization"] = auth;
                                int code;
                                try { using (var res = (HttpWebResponse)req.GetResponse()) code = (int)res.StatusCode; }
                                catch (WebException e)
                                {
                                    var res = e.Response as HttpWebResponse;
                                    Check(res != null, "port " + l.LocalPort + " gave no HTTP answer: " + e.Status);
                                    code = (int)res.StatusCode;
                                }
                                if (code < 400) report.Add("/" + path + (auth == null ? " without" : " with wrong") + " credentials -> " + code);
                            }
                    Check(report.Count == 0, string.Join(", ", report.Take(6)));
                    return listeners.Count + " listener(s), all 127.0.0.1; missing and wrong credentials rejected";
                }
            });
        }

        static void Connections()
        {
            foreach (var kind in new[] { "sftp", "ftps-explicit" })
                Test("security.only_configured_and_loopback." + kind, 150, () =>
                {
                    using (var m = new Mount(kind))
                    {
                        var pids = new HashSet<int>(EngineCommandLines().Keys);
                        Check(pids.Count > 0, "no engine process found");
                        pids.Add(Process.GetCurrentProcess().Id);   // the in-process engine
                        var outside = new HashSet<string>();
                        int samples = 0, seen = 0;
                        string big = Path.Combine(work, "conn.bin");
                        WriteRandom(big, 8 * MB);
                        var io = Task.Run(() => { File.Copy(big, m.D("conn.bin")); Hash(m.D("conn.bin")); File.ReadAllText(m.D("marker.txt")); });
                        var sw = Stopwatch.StartNew();
                        while (sw.Elapsed.TotalSeconds < 15)
                        {
                            foreach (var x in Sockets().Where(x => !x.Listening && pids.Contains(x.Pid)))
                            {
                                seen++;
                                if (!IPAddress.IsLoopback(x.Remote) && !x.Remote.Equals(IPAddress.Any) && !x.Remote.Equals(IPAddress.IPv6Any)) outside.Add(x.Remote + ":" + x.RemotePort);
                            }
                            samples++;
                            Thread.Sleep(100);
                        }
                        Check(io.Wait(60000), "IO hung");
                        Check(seen > 0, "no connections observed");
                        Check(outside.Count == 0, "connections to other hosts: " + string.Join(", ", outside));
                        return samples + " TCP samples during IO: only loopback (TCP only; UDP/DNS not observed)";
                    }
                });
        }
    }
}
