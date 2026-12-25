// "No record of what is on the servers or of what was downloaded or uploaded", checked at every stage.
// Outside CITADEL_DATA everything is read-only, only the lab's own markers are searched for, and nothing
// else that is read is ever printed.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Citadel;

namespace CitadelLab
{
    static partial class TestLab
    {
        /// <summary>The engine's control API clients, found inside the manager so their history can be queried.</summary>
        static List<object> FindRcClients()
        {
            var found = new List<object>();
            var seen = new HashSet<object>();
            var todo = new Queue<object>(); todo.Enqueue(mgr);
            while (todo.Count > 0 && seen.Count < 5000)
            {
                var o = todo.Dequeue();
                if (o == null || !seen.Add(o)) continue;
                var t = o.GetType();
                if (t.Name == "RcClient") { found.Add(o); continue; }
                var many = o as IEnumerable;
                if (many != null && !(o is string)) { try { foreach (var x in many) todo.Enqueue(x is DictionaryEntry ? ((DictionaryEntry)x).Value : x); } catch (InvalidOperationException) { } }
                if (t.IsGenericType && t.Name.StartsWith("KeyValuePair")) todo.Enqueue(t.GetProperty("Value").GetValue(o, null));
                if (t.Namespace == "Citadel")
                    foreach (var f in t.GetFields(BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public))
                        if (!f.FieldType.IsPrimitive) todo.Enqueue(f.GetValue(o));
            }
            return found;
        }

        /// <summary>Raw JSON of an rc call made with the engine's own port and credentials, or null.</summary>
        static string RcRaw(object client, string path)
        {
            var t = client.GetType();
            Func<string, object> member = name =>
            {
                var f = t.GetField(name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.IgnoreCase);
                if (f != null) return f.GetValue(client);
                var p = t.GetProperty(name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.IgnoreCase);
                return p == null ? null : p.GetValue(client, null);
            };
            object port = member("Port"), user = member("User"), pass = member("Pass");
            if (port == null || user == null || pass == null) return null;
            try
            {
                using (var w = new System.Net.WebClient())
                {
                    w.Proxy = null;
                    w.Headers["Authorization"] = "Basic " + Convert.ToBase64String(System.Text.Encoding.ASCII.GetBytes(user + ":" + pass));
                    w.Headers["Content-Type"] = "application/json";
                    return w.UploadString("http://127.0.0.1:" + port + "/" + path, "{}");
                }
            }
            catch (System.Net.WebException) { return null; }
        }

        static IEnumerable<string> EventLogHits(Marks marks, DateTime since)
        {
            var hits = new List<string>();
            using (var log = new EventLog("Application"))
            {
                var entries = log.Entries;
                for (int i = entries.Count - 1; i >= 0; i--)
                {
                    var e = entries[i];
                    if (e.TimeGenerated.ToUniversalTime() < since) break;
                    string hit = marks.In(e.Message + "\n" + string.Join("\n", e.ReplacementStrings));
                    if (hit != null) hits.Add(hit + " in Application event " + e.InstanceId + " from " + e.Source);
                }
            }
            return hits;
        }

        static string[] OutsideFolders()
        {
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            return new[] { Path.GetTempPath(), Path.Combine(local, "CrashDumps"), Path.Combine(local, @"Microsoft\Windows\WER"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\WER"),
                Path.Combine(roaming, "rclone"), Path.Combine(local, "rclone") };
        }

        static void NoRecordsTests()
        {
            foreach (var kind in new[] { "sftp", "ftps-explicit" })
                Test("privacy.no_records_lifecycle." + kind, 600, () =>
                {
                    NewManager();
                    var dm = Mgr;
                    var s = Srv(kind);
                    var since = DateTime.UtcNow.AddSeconds(-2);
                    var marks = new Marks();
                    Func<string, string, string> mark = (label, tag) => { var v = Marks.New(tag); marks.Add(label, v); return v; };
                    string folder = mark("server folder name", "sfold"), onlyListed = mark("name only ever listed", "lst"), down = mark("downloaded file name", "dl"),
                        downData = mark("downloaded content", "dld"), up = mark("uploaded file name", "ul"), upData = mark("uploaded content", "uld"),
                        renamed = mark("renamed-to name", "ren"), deleted = mark("deleted file name", "del"), failName = mark("failed-then-retried file name", "fail"),
                        failData = mark("failed-then-retried content", "faild");
                    string dir = Path.Combine(s.Root, folder);
                    Directory.CreateDirectory(Path.Combine(dir, onlyListed + "-folder"));
                    File.WriteAllText(Path.Combine(dir, onlyListed), "x");
                    File.WriteAllText(Path.Combine(dir, down), downData);
                    Thread.Sleep(1500);   // let the lab server's 1 s directory cache expire
                    var c = Config(s, folder);
                    Pin(c);
                    var drive = Connect(c);

                    var found = new List<string>();
                    Windows.LastStage = "connect";
                    var titles = new HashSet<string>();
                    // pending: markers that may be on disk because that file is not uploaded yet.
                    Action<string, bool> scan = (stage, pending) =>
                    {
                        Windows.LastStage = stage;
                        int n;
                        var hits = Scan(marks, Ever, IsPinFile, out n, Paths.DataRoot);
                        hits.AddRange(Scan(marks, since, p => false, out n, OutsideFolders()));
                        if (pending) hits.RemoveAll(h => h.StartsWith("failed-then-retried") || (h.StartsWith("server folder name in a path name") && h.Contains("DATA\\cache")));
                        foreach (var h in hits) if (!found.Any(f => f.EndsWith(h))) found.Add("[after " + stage + "] " + h);
                        foreach (var kv in Windows.AllTitles())
                        {
                            var hit = marks.In(kv.Value);
                            if (hit != null) titles.Add(hit + " in a window title (pid " + kv.Key + ", after " + stage + ")");
                        }
                        foreach (var kv in EngineCommandLines())
                        {
                            var hit = marks.In(kv.Value);
                            if (hit != null) titles.Add(hit + " on a child command line");
                        }
                    };
                    Action settle = () => { Until(() => mgr.GetStatus(c.Id).PendingUploads == 0, 90, "no pending uploads"); Thread.Sleep(6000); };

                    Directory.GetFileSystemEntries(drive);
                    Thread.Sleep(3000);
                    scan("listing only", false);
                    Check(File.ReadAllText(drive + down) == downData, "download failed");
                    Thread.Sleep(3000);
                    scan("download", false);
                    File.WriteAllText(drive + up, upData);
                    Until(() => File.ReadAllText(Path.Combine(dir, up)) == upData, 60, "upload");
                    settle();
                    scan("upload", false);
                    File.Move(drive + up, drive + renamed);
                    Until(() => File.Exists(Path.Combine(dir, renamed)), 60, "rename");
                    settle();
                    scan("rename", false);
                    File.WriteAllText(drive + deleted, "x");
                    Until(() => File.Exists(Path.Combine(dir, deleted)), 60, "upload of file to delete");
                    File.Delete(drive + deleted);
                    Until(() => !File.Exists(Path.Combine(dir, deleted)), 60, "delete");
                    settle();
                    scan("delete", false);

                    s.Proxy.Drop = true;
                    // With the link down the drive may refuse the write outright; that is noted, and the scans go on.
                    bool accepted = true;
                    try { File.WriteAllText(drive + failName, failData); }
                    catch (IOException) { accepted = false; }
                    Thread.Sleep(15000);
                    Check(!File.Exists(Path.Combine(dir, failName)), "upload did not fail");
                    scan("failed upload", true);
                    s.Proxy.Drop = false;
                    if (accepted) Until(() => File.Exists(Path.Combine(dir, failName)) && File.ReadAllText(Path.Combine(dir, failName)) == failData, 150, "failed upload is retried and arrives");
                    settle();
                    scan(accepted ? "retried upload completed" : "refused write", false);

                    // Control API history, asked with the engine's own credentials once transfers have ended.
                    var clients = FindRcClients();
                    var history = new List<string>();
                    int asked = 0;
                    foreach (var rc in clients)
                        foreach (var call in new[] { "core/transferred", "core/stats", "vfs/queue" })
                        {
                            var json = RcRaw(rc, call);
                            if (json == null) continue;
                            asked++;
                            var hit = marks.In(json);
                            if (hit != null) history.Add(call + " still returns " + hit);
                        }

                    var pids = EngineCommandLines().Keys.ToList();
                    Check(pids.Count > 0, "no engine process to crash");
                    foreach (var pid in pids) try { var p = Process.GetProcessById(pid); p.Kill(); p.WaitForExit(5000); } catch (ArgumentException) { }
                    Thread.Sleep(10000);
                    scan("engine crash", false);
                    Disconnect(c);
                    Thread.Sleep(3000);
                    scan("disconnect", false);
                    mgr.DeleteCache(c.Id);
                    Connect(c);
                    Check(File.ReadAllText(drive + down) == downData, "download after reconnect failed");
                    NewManager();
                    Thread.Sleep(5000);
                    scan("Dispose", false);
                    found.AddRange(titles);
                    var events = EventLogHits(marks, since).ToList();
                    found.AddRange(events);
                    found.AddRange(history.Distinct());
                    string writeNote = accepted ? "" : "; note: writing a new file while the server was unreachable failed with an I/O error";
                    string rcNote = writeNote + (asked == 0 ? "; control API history COULD NOT be queried (no RcClient found)" : "; control API history queried (" + asked + " calls)");
                    Check(found.Count == 0, found.Count + " record(s): " + string.Join(" ;; ", found.Take(20)) + rcNote);
                    Check(asked > 0, "control API history not queried");
                    return "no marker in CITADEL_DATA at any stage, outside folders, event log, command lines, window titles or control API history" + rcNote;
                });
            if (mgr != null) DisconnectLeftovers();
        }
    }
}
