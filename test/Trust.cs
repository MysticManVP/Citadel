// Unconfirmed servers get no credentials; damaged holding records lose nothing; truncated FTPS is not complete.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Citadel;

namespace CitadelLab
{
    static partial class TestLab
    {
        static void TrustAndIntegrityTests()
        {
            Test("security.unconfirmed_server_no_login.sftp", 150, () =>
            {
                var dm = Mgr;
                using (var s = new SftpServer(work))
                {
                    var c = Config(s);
                    var r = TestServer(c);
                    c.DriveLetter = FreeLetter(); connected.Add(c);
                    mgr.ConnectAsync(c);
                    var st = WaitState(c.Id, 40, DriveState.Error, DriveState.Connected);
                    Disconnect(c);
                    Thread.Sleep(1000);
                    var auth = LogLines(s.Log).Where(l => l.Contains("SSH login from") || Regex.IsMatch(l, "(password|publickey) rejected")).ToList();
                    Check(!r.Ok && !string.IsNullOrWhiteSpace(r.HostKeys), "TestAsync without a pin: Ok=" + r.Ok + ", keys returned=" + !string.IsNullOrWhiteSpace(r.HostKeys));
                    Check(st.State == DriveState.Error, "connect without a pin ended " + st.State);
                    Check(auth.Count == 0, auth.Count + " login attempt(s) reached the unconfirmed server");
                    return "keys returned, Ok=false, connect -> Error, server saw no login attempt";
                }
            });
            foreach (var explicitTls in new[] { true, false })
                Test("security.unconfirmed_server_no_login." + (explicitTls ? "ftps-explicit" : "ftps-implicit"), 150, () =>
                {
                    var dm = Mgr;
                    using (var s = new FtpsServer(work, explicitTls))
                    {
                        var c = Config(s);
                        c.AllowUntrustedCertificate = false;
                        var r = TestServer(c);
                        c.DriveLetter = FreeLetter(); connected.Add(c);
                        mgr.ConnectAsync(c);
                        var st = WaitState(c.Id, 40, DriveState.Error, DriveState.Connected);
                        Disconnect(c);
                        Check(!r.Ok && r.CertificateUntrusted && !string.IsNullOrWhiteSpace(r.CertificatePem),
                            "TestAsync: Ok=" + r.Ok + " CertificateUntrusted=" + r.CertificateUntrusted + " pem returned=" + !string.IsNullOrWhiteSpace(r.CertificatePem));
                        Check(st.State == DriveState.Error, "connect ended " + st.State);
                        Check(s.Proxy.Stats.PasswordCommands == 0, "PASS reached the unconfirmed server " + s.Proxy.Stats.PasswordCommands + " time(s)");
                        return "certificate returned, Ok=false, connect -> Error, no PASS received";
                    }
                });
            DamagedHoldingTest();
            TruncationTests();
            if (mgr != null) DisconnectLeftovers();
        }

        static byte[] ReadShared(string path)
        {
            using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                var ms = new MemoryStream(); f.CopyTo(ms); return ms.ToArray();
            }
        }

        static void DamagedHoldingTest()
        {
            Test("privacy.damaged_holding_records_lose_nothing", 400, () =>
            {
                var dm = Mgr;
                var s = Srv("sftp");
                string dirName = "damaged-" + Guid.NewGuid().ToString("N").Substring(0, 6);
                string dir = Path.Combine(s.Root, dirName), source = Path.Combine(work, dirName);
                Directory.CreateDirectory(dir); Directory.CreateDirectory(source);
                var names = new[] { "good.bin", "truncated-record.bin", "deleted-record.bin", "zeroed-record.bin" };
                var content = new Dictionary<string, byte[]>();
                var marks = new Dictionary<string, Marks>();
                foreach (var n in names)
                {
                    string marker = Marks.New("body");
                    marks[n] = new Marks(); marks[n].Add(n, marker);
                    var line = Encoding.ASCII.GetBytes(marker + "\n");
                    var b = new byte[256 * 1024];
                    for (int i = 0; i < b.Length; i++) b[i] = line[i % line.Length];
                    content[n] = b;
                    File.WriteAllBytes(Path.Combine(source, n), b);
                    File.WriteAllText(Path.Combine(dir, n), "original " + n);
                }
                var c = Config(s, dirName);
                Pin(c);
                c.DriveLetter = FreeLetter();
                string note = CrashAfterWriting(c, "", "", null, source);

                var records = Directory.GetFiles(Paths.CacheDir(c.Id), "*", SearchOption.AllDirectories).Where(p => p.Contains("\\vfsMeta\\")).ToList();
                Func<string, string> record = n =>
                {
                    var r = records.FirstOrDefault(p => Path.GetFileName(p) == n);
                    Check(r != null, "no holding record found for " + n + " after the crash (" + records.Count + " records)");
                    return r;
                };
                record(names[0]);
                var bytes = File.ReadAllBytes(record(names[1]));
                File.WriteAllBytes(record(names[1]), bytes.Take(bytes.Length / 2).ToArray());
                File.Delete(record(names[2]));
                File.WriteAllBytes(record(names[3]), new byte[new FileInfo(record(names[3])).Length]);

                Func<string, bool> heldIntact = n => Directory.GetFiles(Paths.CacheDir(c.Id), "*", SearchOption.AllDirectories)
                    .Any(p => { try { return new FileInfo(p).Length == content[n].Length && ReadShared(p).SequenceEqual(content[n]); } catch (IOException) { return false; } });
                var again = Mgr;
                c.UploadLimit = 0;
                Connect(c);
                var problems = new List<string>();
                try { Until(() => File.ReadAllBytes(Path.Combine(dir, names[0])).SequenceEqual(content[names[0]]), 90, "good file arrives"); }
                catch (Fail) { problems.Add("the undamaged pending file did not arrive"); }
                Thread.Sleep(20000);
                Action<string> check = stage =>
                {
                    foreach (var n in names.Skip(1))
                    {
                        if (File.ReadAllText(Path.Combine(dir, n)) != "original " + n) problems.Add(n + ": server copy overwritten (" + stage + ")");
                        if (!heldIntact(n)) problems.Add(n + ": no intact local copy under CITADEL_DATA (" + stage + ")");
                    }
                };
                check("after reconnect");
                Disconnect(c);
                check("after disconnect");
                NewManager();
                check("after Dispose");
                Check(problems.Count == 0, string.Join("; ", problems.Distinct()) + note);
                return "good file arrived; three with damaged records kept intact locally, server copies untouched" + note;
            });
        }

        static void TruncationTests()
        {
            foreach (var explicitTls in new[] { true, false })
            {
                string kind = explicitTls ? "ftps-explicit" : "ftps-implicit";
                Test("integrity.truncated_download_rejected." + kind, 300, () =>
                {
                    using (var m = new Mount(kind))
                    {
                        string hash = WriteRandom(m.H("trunc.bin"), 4 * MB);
                        Until(() => new FileInfo(m.D("trunc.bin")).Length == 4 * MB, 60, "listed");
                        int before = m.S.Proxy.Stats.Cuts;
                        m.S.Proxy.CutDownloadAfter = (int)MB;
                        string outcome = Bounded(() =>
                        {
                            var data = new MemoryStream();
                            using (var f = new FileStream(m.D("trunc.bin"), FileMode.Open, FileAccess.Read)) f.CopyTo(data);
                            using (var sha = System.Security.Cryptography.SHA256.Create())
                                return data.Length == 4 * MB && BitConverter.ToString(sha.ComputeHash(data.ToArray())) == hash ? "complete and correct" : "WRONG: " + data.Length + " bytes accepted";
                        }, 120);
                        int cuts = m.S.Proxy.Stats.Cuts - before;
                        m.S.Proxy.CutDownloadAfter = 0;
                        Check(cuts > 0, "the fault was never applied; test not meaningful");
                        Check(!outcome.StartsWith("WRONG"), "truncated download accepted: " + outcome);
                        return cuts + " truncated transfer(s); the read gave " + outcome;
                    }
                });
                Test("integrity.truncated_upload_rejected." + kind, 300, () =>
                {
                    using (var m = new Mount(kind))
                    {
                        string local = Path.Combine(work, "tu.bin"), hash = WriteRandom(local, 4 * MB);
                        int before = m.S.Proxy.Stats.Cuts;
                        m.S.Proxy.CutUploadAfter = (int)MB;
                        File.Copy(local, m.D("tu.bin"));
                        Until(() => m.S.Proxy.Stats.Cuts > before, 60, "an upload is cut");
                        var sw = Stopwatch.StartNew();
                        bool claimedDone = false;
                        while (sw.Elapsed.TotalSeconds < 15)
                        {
                            var st = mgr.GetStatus(m.C.Id);
                            bool whole = File.Exists(m.H("tu.bin")) && new FileInfo(m.H("tu.bin")).Length == 4 * MB;
                            if (st.PendingUploads == 0 && st.FailedUploads == 0 && !whole && sw.Elapsed.TotalSeconds > 3) claimedDone = true;
                            Thread.Sleep(200);
                        }
                        int cuts = m.S.Proxy.Stats.Cuts - before;
                        m.S.Proxy.CutUploadAfter = 0;
                        Check(!claimedDone, "status showed nothing pending or failed while the server had only part of the file");
                        double s = OnServer(m.H("tu.bin"), 4 * MB, hash, 180);
                        return cuts + " truncated transfer(s); kept as unfinished; intact " + s.ToString("0") + " s after the fault ended";
                    }
                });
            }
        }
    }
}
