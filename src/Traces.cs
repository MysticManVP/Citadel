using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;

namespace Citadel
{
    /// <summary>Windows itself notes recently opened files as shortcuts. This removes the ones that point
    /// at a Citadel drive, and only those: a shortcut is deleted only if the location Windows recorded for its
    /// target is under \\Citadel\ and is served by WinFsp. A real computer named Citadel, or a shortcut that
    /// merely mentions such an address, is left alone.</summary>
    public static class Traces
    {
        static readonly object gate = new object();
        static Timer timer;
        // Shortcuts already looked at, by size and time, so that each is read once and not every few seconds.
        static readonly Dictionary<string, long> notOurs = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);

        /// <summary>Cleans now and every few seconds until Stop. Does nothing in test runs.</summary>
        public static void Start()
        {
            if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CITADEL_DATA"))) return;
            lock (gate) if (timer == null) timer = new Timer(delegate { SweepUser(); }, null, 0, 10000);
        }

        /// <summary>Stops, after one last clean.</summary>
        public static void Stop()
        {
            Timer t;
            lock (gate) { t = timer; timer = null; }
            if (t == null) return;
            t.Dispose();
            SweepUser(5000);   // a sweep may be running right now; the last one has to come after it
        }

        static void SweepUser(int waitMs = 0)
        {
            if (!Monitor.TryEnter(gate, waitMs)) return;
            try
            {
                Sweep(Environment.GetFolderPath(Environment.SpecialFolder.Recent));
                Sweep(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Office\Recent"));
            }
            catch (Exception ex) { Log.Write("traces", ex); }   // on a timer thread, where it would end the program
            finally { Monitor.Exit(gate); }
        }

        internal static int Sweep(string folder)
        {
            int removed = 0;
            FileInfo[] files;
            try
            {
                if (!Directory.Exists(folder)) return 0;
                files = new DirectoryInfo(folder).GetFiles("*.lnk", SearchOption.TopDirectoryOnly);
            }
            catch (IOException) { return 0; }
            catch (UnauthorizedAccessException) { return 0; }
            foreach (FileInfo f in files)
            {
                try
                {
                    long stamp = f.LastWriteTimeUtc.Ticks ^ f.Length, seen;
                    if (notOurs.TryGetValue(f.FullName, out seen) && seen == stamp) continue;
                    if (f.Length > 1024 * 1024 || !PointsAtCitadel(File.ReadAllBytes(f.FullName)))
                    {
                        if (notOurs.Count > 5000) notOurs.Clear();
                        notOurs[f.FullName] = stamp;
                        continue;
                    }
                    f.Delete();
                    removed++;
                }
                catch (IOException) { }                 // in use: next round
                catch (UnauthorizedAccessException) { }
            }
            return removed;
        }

        const int WinFspProvider = 0x00250000;

        /// <summary>Reads the target's network location out of a shell link (MS-SHLLINK: header, item list, LinkInfo).</summary>
        internal static bool PointsAtCitadel(byte[] d)
        {
            if (d.Length < 78 || Int(d, 0) != 0x4C) return false;
            int flags = Int(d, 20), info = 76;
            if ((flags & 1) != 0) info += 2 + BitConverter.ToUInt16(d, 76);
            if ((flags & 2) == 0 || (Int(d, info + 8) & 2) == 0) return false;   // no location recorded, or a local one
            int net = info + Int(d, info + 20);
            if (net <= info || (Int(d, net + 4) & 2) == 0 || Int(d, net + 16) != WinFspProvider) return false;
            const string prefix = @"\\Citadel\";
            int name = net + Int(d, net + 8);
            return name > net && name + prefix.Length <= d.Length
                && string.Equals(Encoding.ASCII.GetString(d, name, prefix.Length), prefix, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>0 outside the file.</summary>
        static int Int(byte[] d, int at) { return at < 0 || at > d.Length - 4 ? 0 : BitConverter.ToInt32(d, at); }
    }
}
