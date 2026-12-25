// "Behaves like a NAS": nothing downloaded to this PC, holding files removed promptly, seeking.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Citadel;

namespace CitadelLab
{
    static partial class TestLab
    {
        /// <summary>A file of repeating marker lines, numbered so that reads at any offset can be verified.</summary>
        static void WriteMarked(string path, string marker, long size)
        {
            var block = MarkedBlock(marker);
            using (var f = File.Create(path))
                for (long at = 0; at < size; at += block.Length) f.Write(block, 0, (int)Math.Min(block.Length, size - at));
        }
        static byte[] MarkedBlock(string marker)
        {
            var sb = new StringBuilder();
            for (int i = 0; sb.Length < 65536; i++) sb.Append(marker).Append(i.ToString("x8")).Append('\n');
            var b = new byte[65521];   // prime length, so the pattern does not line up with transfer blocks
            Encoding.ASCII.GetBytes(sb.ToString(0, b.Length), 0, b.Length, b, 0);
            return b;
        }
        static void CheckMarked(byte[] block, byte[] got, int count, long offset)
        {
            for (int i = 0; i < count; i++)
                if (got[i] != block[(offset + i) % block.Length]) throw new Fail("wrong data at offset " + (offset + i));
        }
        static void ReadAt(FileStream f, byte[] buf, long offset, int count, byte[] block)
        {
            f.Position = offset;
            for (int got = 0; got < count;)
            {
                int n = f.Read(buf, got, count - got);
                Check(n > 0, "short read at " + (offset + got));
                got += n;
            }
            CheckMarked(block, buf, count, offset);
        }

        /// <summary>Polls CITADEL_DATA and new %TEMP% files for marked content while the drive is used.</summary>
        sealed class DiskWatch : IDisposable
        {
            public readonly HashSet<string> Hits = new HashSet<string>();
            public long PeakDataBytes;
            public int Passes;
            public volatile bool Overflowed;
            readonly List<FileSystemWatcher> watchers = new List<FileSystemWatcher>();
            readonly Thread thread;
            volatile bool stop;
            public DiskWatch(Marks marks)
            {
                // %TEMP% is large, so it is watched by change events; CITADEL_DATA is also walked every pass.
                var since = DateTime.UtcNow.AddSeconds(-1);
                var changed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                string temp = Path.GetTempPath();
                FileSystemEventHandler note = (o, e) =>
                {
                    bool ours = e.FullPath.StartsWith(Paths.DataRoot, StringComparison.OrdinalIgnoreCase);
                    if (ours || (e.FullPath.IndexOf("\\claude\\", StringComparison.OrdinalIgnoreCase) < 0 && e.FullPath.IndexOf("\\citadel-lab\\", StringComparison.OrdinalIgnoreCase) < 0))
                        lock (changed) changed.Add(e.FullPath);
                };
                foreach (var root in new[] { temp, Paths.DataRoot })
                {
                    var w = new FileSystemWatcher(root) { IncludeSubdirectories = true, InternalBufferSize = 65536 };
                    w.Created += note; w.Changed += note; w.Renamed += (o, e) => note(o, e);
                    w.Error += (o, e) => Overflowed = true;
                    w.EnableRaisingEvents = true;
                    watchers.Add(w);
                }
                thread = new Thread(() =>
                {
                    while (!stop)
                    {
                        int n;
                        foreach (var h in Scan(marks, since, p => false, out n, Paths.DataRoot)) lock (Hits) Hits.Add(h);
                        string[] paths;
                        lock (changed) paths = changed.ToArray();
                        foreach (var p in paths)
                            try
                            {
                                if (!File.Exists(p) || p.Equals(Paths.EngineExe, StringComparison.OrdinalIgnoreCase)) continue;
                                string hit = marks.InFile(p);
                                if (hit != null) lock (Hits) Hits.Add(hit + " inside " + Where(p));
                            }
                            catch (IOException) { }
                            catch (UnauthorizedAccessException) { }
                        try
                        {
                            long size = new DirectoryInfo(Paths.DataRoot).GetFiles("*", SearchOption.AllDirectories)
                                .Where(f => !f.FullName.Equals(Paths.EngineExe, StringComparison.OrdinalIgnoreCase)).Sum(f => f.Length);
                            PeakDataBytes = Math.Max(PeakDataBytes, size);
                        }
                        catch (IOException) { }
                        Passes++;
                        Thread.Sleep(100);
                    }
                }) { IsBackground = true };
                thread.Start();
            }
            public void Dispose() { stop = true; thread.Join(30000); foreach (var w in watchers) w.Dispose(); watchers.Clear(); }
        }

        static void StreamingTests()
        {
            foreach (var kind in new[] { "sftp", "ftps-explicit" })
            {
                Test("privacy.no_download_to_disk." + kind, 600, () =>
                {
                    using (var m = new Mount(kind))
                    {
                        long size = (quick ? 64 : 200) * MB;
                        string marker = Marks.New("body");
                        var marks = new Marks(); marks.Add("file content", marker);
                        var block = MarkedBlock(marker);
                        WriteMarked(m.H("big.bin"), marker, size);
                        Until(() => new FileInfo(m.D("big.bin")).Length == size, 30, "listed");
                        // The copy destination is the test's own, deliberately outside both watched folders.
                        string dest = Path.Combine(work, "copied-off.bin");
                        Check(!dest.StartsWith(Paths.DataRoot, StringComparison.OrdinalIgnoreCase),
                            "copy destination is inside CITADEL_DATA");
                        using (var watch = new DiskWatch(marks))
                        {
                            var buf = new byte[1 << 20];
                            using (var f = new FileStream(m.D("big.bin"), FileMode.Open, FileAccess.Read, FileShare.Read))
                            {
                                for (long at = 0; at < 32 * MB; at += buf.Length) ReadAt(f, buf, at, buf.Length, block);
                                foreach (double where in new[] { 0.9, 0.5, 0.1, 0.75 }) ReadAt(f, buf, (long)(size * where), buf.Length, block);
                                Thread.Sleep(1500);   // a player pausing with the file open
                            }
                            File.Copy(m.D("big.bin"), dest, true);
                            Thread.Sleep(3000);
                            watch.Dispose();
                            Check(new FileInfo(dest).Length == size, "copy incomplete");
                            Check(watch.Passes >= 3, "watcher only made " + watch.Passes + " passes");
                            lock (watch.Hits)
                                Check(watch.Hits.Count == 0, "file content on local disk: " + string.Join("; ", watch.Hits.Take(5)) + "; peak " + watch.PeakDataBytes / MB + " MB under CITADEL_DATA");
                            Check(watch.PeakDataBytes < 8 * MB, "CITADEL_DATA grew to " + watch.PeakDataBytes / MB + " MB while only reading");
                            return "read, seek and copy of " + size / MB + " MB: no content seen in " + watch.Passes + " scans, peak " + watch.PeakDataBytes / 1024 + " KB under CITADEL_DATA";
                        }
                    }
                });
                foreach (var mode in new[] { "write", "read_write" })
                    Test("privacy.holding_file_removed_" + mode + "." + kind, 200, () =>
                    {
                        using (var m = new Mount(kind))
                        {
                            string marker = Marks.New("hold");
                            var marks = new Marks(); marks.Add("file content", marker);
                            var data = new byte[2 << 20];
                            var line = Encoding.ASCII.GetBytes(marker + "\n");
                            for (int i = 0; i < data.Length; i++) data[i] = line[i % line.Length];
                            var expect = data;
                            if (mode == "write") File.WriteAllBytes(m.D("h.bin"), data);
                            else
                            {
                                File.WriteAllBytes(m.H("h.bin"), data);
                                Until(() => new FileInfo(m.D("h.bin")).Length == data.Length, 30, "listed");
                                expect = (byte[])data.Clone();
                                using (var f = new FileStream(m.D("h.bin"), FileMode.Open, FileAccess.ReadWrite))
                                {
                                    f.Read(new byte[4096], 0, 4096);
                                    f.Position = 1 << 20;
                                    var patch = Encoding.ASCII.GetBytes("patched!");
                                    f.Write(patch, 0, patch.Length);
                                    Buffer.BlockCopy(patch, 0, expect, 1 << 20, patch.Length);
                                }
                            }
                            var closed = Stopwatch.StartNew();
                            Until(() => File.Exists(m.H("h.bin")) && File.ReadAllBytes(m.H("h.bin")).SequenceEqual(expect), 90, "server has the written file");
                            double uploaded = closed.Elapsed.TotalSeconds;
                            int n;
                            List<string> hits;
                            while ((hits = Scan(marks, Ever, p => false, out n, Paths.DataRoot)).Count > 0 && closed.Elapsed.TotalSeconds < uploaded + 60) Thread.Sleep(250);
                            double gone = closed.Elapsed.TotalSeconds;
                            hits.AddRange(Scan(marks, DateTime.UtcNow.AddMinutes(-5), p => false, out n, Path.GetTempPath()));
                            Check(hits.Count == 0, "content still on disk " + (gone - uploaded).ToString("0") + " s after upload: " + string.Join("; ", hits.Take(3)));
                            string text = string.Format("on server {0:0.0} s after close; no content left on disk {1:0.0} s after close ({2:0.0} s after upload)", uploaded, gone, gone - uploaded);
                            Check(gone - uploaded <= 15, "holding file kept too long: " + text);
                            return text;
                        }
                    });
                Test("throughput." + kind + ".seek_and_random_rtt80ms", 400, () =>
                {
                    using (var m = new Mount(kind))
                    {
                        long size = (quick ? 48 : 200) * MB;
                        string marker = Marks.New("seek");
                        var block = MarkedBlock(marker);
                        WriteMarked(m.H("video.bin"), marker, size);
                        Until(() => new FileInfo(m.D("video.bin")).Length == size, 30, "listed");
                        m.S.Proxy.DelayMs = 40;
                        var buf = new byte[1 << 20];
                        var random = new List<double>();
                        var rng = new Random(11);
                        using (var f = new FileStream(m.D("video.bin"), FileMode.Open, FileAccess.Read, FileShare.Read, 1))
                            for (int i = 0; i < 30; i++)
                            {
                                var sw = Stopwatch.StartNew();
                                ReadAt(f, buf, (long)(rng.NextDouble() * (size - 65536)), 65536, block);
                                random.Add(sw.Elapsed.TotalSeconds);
                            }
                        random.Sort();
                        var seeks = new List<double>();
                        double streamed = 0;
                        using (var f = new FileStream(m.D("video.bin"), FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16))
                            foreach (double where in new[] { 0.0, 0.5, 0.9, 0.1, 0.7 })
                            {
                                long at = (long)(size * where);
                                var sw = Stopwatch.StartNew();
                                ReadAt(f, buf, at, 65536, block);
                                seeks.Add(sw.Elapsed.TotalSeconds);
                                sw.Restart();
                                for (int i = 0; i < 4; i++) ReadAt(f, buf, at + 65536 + i * (long)buf.Length, buf.Length, block);
                                streamed += 4 * MB / sw.Elapsed.TotalSeconds / 5;
                            }
                        string text = string.Format("64 KB random read median {0:0.00} s, worst {1:0.00} s; seek to first 64 KB {2} s; then {3} average",
                            random[random.Count / 2], random[random.Count - 1], string.Join("/", seeks.Select(x => x.ToString("0.00"))), MBs(streamed));
                        Check(random[random.Count / 2] <= 1.5 && random[random.Count - 1] <= 5 && seeks.Max() <= 3, "slow seeking: " + text);
                        return text;
                    }
                });
                Test("streaming.same_file_open_twice." + kind, 200, () =>
                {
                    using (var m = new Mount(kind))
                    {
                        long size = 24 * MB;
                        string marker = Marks.New("twice");
                        var block = MarkedBlock(marker);
                        WriteMarked(m.H("two.bin"), marker, size);
                        Until(() => new FileInfo(m.D("two.bin")).Length == size, 30, "listed");
                        var sw = Stopwatch.StartNew();
                        using (var a = new FileStream(m.D("two.bin"), FileMode.Open, FileAccess.Read, FileShare.Read))
                        using (var b = new FileStream(m.D("two.bin"), FileMode.Open, FileAccess.Read, FileShare.Read))
                        {
                            Action<FileStream, long> run = (f, from) =>
                            {
                                var buf = new byte[1 << 18];
                                for (long i = 0; i < size; i += buf.Length) ReadAt(f, buf, (from + i) % size, buf.Length, block);
                            };
                            Task.WaitAll(Task.Run(() => run(a, 0)), Task.Run(() => run(b, size / 2)));
                        }
                        return "two handles read " + size / MB + " MB each from different offsets, all correct, " + MBs(2 * size / sw.Elapsed.TotalSeconds);
                    }
                });
            }
            if (mgr != null) DisconnectLeftovers();
        }
    }
}
