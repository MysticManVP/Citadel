using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace Citadel
{
    /// <summary>Finishes renames that rclone 1.69 drops. If a file is renamed in the moment its upload completes,
    /// rclone uploads it once more under the old name and forgets the new one. This notes files renamed on the
    /// drive around an upload and, when all is quiet, asks the server whether the old name is still there.
    /// After such a mix-up rclone may also store later saves under the old name, so a repaired pair is remembered for
    /// a while and repaired again, but only when this drive itself has just uploaded under the old name: somebody
    /// else's new file of that name is never touched. Names are kept in memory only.</summary>
    sealed class RenameGuard : IDisposable
    {
        sealed class Note { public string Old, New; public double At; public bool Repaired, Again; public int Tries;
            /// <summary>Deleted on the drive since. rclone may have dropped that too.</summary>
            public bool Gone;
            /// <summary>Size of what this drive uploaded for this file since the rename or the last look; -1: nothing. It may
            /// have landed under the old name. Anything else found there is somebody else's and must not be touched.</summary>
            public long Ours = -1;
            /// <summary>Size and time of the file a repair put in place.</summary>
            public string Stamp = "";
        }
        const double Remember = 3600;
        const int Most = 500;
        static readonly Stopwatch Clock = Stopwatch.StartNew();
        readonly List<Note> _notes = new List<Note>();
        readonly RcClient _rc; readonly string _fs; readonly Func<string, Task> _reload;
        FileSystemWatcher _w; bool _disposed; double _lastUpload = -100; Task _check = Task.FromResult(0);

        public RenameGuard(string root, RcClient rc, string fs, Func<string, Task> reload)
        {
            _rc = rc; _fs = fs; _reload = reload;
            // Opening the drive can block when the server is slow, so nobody waits for it.
            EngineTools.Forget(Task.Run(() =>
            {
                var w = new FileSystemWatcher(root) { IncludeSubdirectories = true, NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName, InternalBufferSize = 65536 };
                w.Renamed += (s, e) => { if (e.OldName != null && e.Name != null) Renamed(Rel(e.OldName), Rel(e.Name)); };
                w.Created += (s, e) => Drop(n => Same(n.Old, Rel(e.Name)) || Same(n.New, Rel(e.Name)));
                w.Deleted += (s, e) => { string gone = Rel(e.Name); lock (_notes) foreach (var n in _notes) if (Same(n.New, gone)) n.Gone = n.Again = true; };
                w.Error += (s, e) => Drop(n => true); // events were lost: better no repair than a wrong one
                w.EnableRaisingEvents = true;
                lock (_notes) { if (!_disposed) { _w = w; return; } }
                w.Dispose();
            }));
        }
        public void Dispose()
        {
            FileSystemWatcher w; lock (_notes) { _disposed = true; w = _w; _w = null; _notes.Clear(); }
            if (w != null) EngineTools.Forget(Task.Run(() => w.Dispose()));
        }
        static string Rel(string n) { return (n ?? "").Replace('\\', '/'); }
        static bool Same(string a, string b) { return string.Equals(a, b, StringComparison.OrdinalIgnoreCase); }
        void Drop(Predicate<Note> which) { lock (_notes) _notes.RemoveAll(which); }

        void Renamed(string old, string now)
        {
            lock (_notes)
            {
                _notes.RemoveAll(n => Same(n.New, now)); // replaced
                var chain = _notes.Find(n => Same(n.New, old));
                if (chain != null)
                {
                    chain.New = now;
                    if (Same(chain.Old, now)) _notes.Remove(chain);
                    // A repaired pair says nothing about this new rename, which gets a note of its own below.
                    if (!chain.Repaired) { chain.At = Clock.Elapsed.TotalSeconds; return; }
                }
                _notes.RemoveAll(n => Same(n.Old, now)); // the old name is in use again
                if (_notes.Count < Most && !Same(old, now)) _notes.Add(new Note { Old = old, New = now, At = Clock.Elapsed.TotalSeconds });
            }
        }

        /// <summary>This drive has finished an upload. In a mix-up rclone may name either: it reports the new name while
        /// it writes to the old one.</summary>
        public void Uploaded(string name, long size)
        {
            _lastUpload = Clock.Elapsed.TotalSeconds;
            lock (_notes) foreach (var n in _notes) if (Same(n.Old, name) || Same(n.New, name)) { n.Ours = size; if (n.Repaired) { n.Again = true; n.Tries = 0; } }
        }

        /// <summary>Called about once a second.</summary>
        public void Tick(bool uploading, CancellationToken tok)
        {
            double now = Clock.Elapsed.TotalSeconds;
            if (uploading) { _lastUpload = now; return; }
            if (now - _lastUpload < 2 || !_check.IsCompleted) return;
            Note[] due;
            lock (_notes)
            {
                // A fresh note with no upload near the rename means no mix-up.
                _notes.RemoveAll(n => n.Repaired ? !n.Again && now - n.At > Remember : now - n.At > 2 && n.Tries == 0 && _lastUpload <= n.At - 3);
                due = _notes.Where(n => (n.Again || !n.Repaired) && now - n.At > 2).ToArray();
            }
            if (due.Length > 0) { _check = Finish(due, tok); EngineTools.Forget(_check); }
        }

        public bool Any { get { lock (_notes) return _notes.Count > 0; } }
        /// <summary>The drive is closing: repair now what would otherwise be done in a moment.</summary>
        public async Task Flush(CancellationToken tok)
        {
            await _check.ConfigureAwait(false);
            Note[] due; lock (_notes) due = _notes.Where(n => n.Again || (!n.Repaired && _lastUpload > n.At - 3)).ToArray();
            await Finish(due, tok, false).ConfigureAwait(false);
        }

        async Task Finish(Note[] due, CancellationToken tok, bool show = true)
        {
            var changed = new HashSet<string>();
            using (var few = new SemaphoreSlim(4))
                await Task.WhenAll(due.Select(async n =>
                {
                    await few.WaitAsync(tok).ConfigureAwait(false);
                    try { await FinishOne(n, changed, tok).ConfigureAwait(false); }
                    finally { few.Release(); }
                })).ConfigureAwait(false);
            if (show) await Task.WhenAll(changed.Select(d => _reload(d))).ConfigureAwait(false);
        }
        async Task FinishOne(Note n, HashSet<string> changed, CancellationToken tok)
        {
            // The note stays in the list meanwhile, so that whatever happens on the drive now can still cancel it.
            string from, to; bool known;
            lock (_notes) { from = n.Old; to = n.New; known = n.Repaired; n.Again = false; }
            bool gone; lock (_notes) gone = n.Gone;
            bool? done = await (gone ? Delete(n, from, to, tok) : Repair(n, from, to, tok)).ConfigureAwait(false);
            if (done == true) lock (changed) { changed.Add(Parent(from)); changed.Add(Parent(to)); }
            lock (_notes)
            {
                n.At = Clock.Elapsed.TotalSeconds;
                if (gone && done != null) _notes.Remove(n);
                else if (done == true) { n.Repaired = true; n.Tries = 0; }
                else if (done == null && ++n.Tries < 20) { if (known || gone) n.Again = true; } // no answer: ask again
                else if (!known && Same(n.New, to) && !n.Gone) _notes.Remove(n);
                else if (known && !n.Again && !n.Gone) n.Ours = -1; // that upload went where it should
            }
        }
        /// <summary>true: repaired. false: nothing to repair. null: the server did not answer.</summary>
        async Task<bool?> Repair(Note n, string from, string to, CancellationToken tok)
        {
            var old = await Stat(from, tok).ConfigureAwait(false);
            if (old == null) return null;
            if (old.Count == 0) return false; // properly gone
            var now = await Stat(to, tok).ConfigureAwait(false);
            if (now == null) return null;
            lock (_notes)
            {
                if (n.Repaired)
                {
                    // Only if what we just uploaded is there and the file we put in place last time has not changed.
                    if (n.Ours < 0 || EngineTools.L(old, "Size") != n.Ours || (now.Count > 0 && Stamp(now) != n.Stamp)) return false;
                }
                else if (now.Count > 0 && Time(now) > Time(old)) return false; // something newer is there
                if (_disposed || !_notes.Contains(n)) return false; // cancelled by something done on the drive
                if (n.Gone) return null;                            // deleted meanwhile: that comes first now
                n.Ours = -1;                                        // it leaves the old name now
                if (!Same(n.New, to)) return null;                  // renamed once more meanwhile
                if (_notes.Exists(x => x != n && (Same(x.Old, from) || (Same(x.New, to) && !x.Repaired) || Same(x.Old, to)))) return false;
            }
            if (await _rc.Call("operations/movefile", new Dictionary<string, object> { { "srcFs", _fs }, { "srcRemote", from }, { "dstFs", _fs }, { "dstRemote", to } }, 60000, tok).ConfigureAwait(false) == null) return null;
            lock (_notes) n.Stamp = Stamp(old); // a rename keeps size and time
            return true;
        }
        /// <summary>The user deleted the file. Removes what the mix-up left of it: the copy this drive itself uploaded
        /// under the old name, and the file a repair put in place if it is still exactly that one.</summary>
        async Task<bool?> Delete(Note n, string from, string to, CancellationToken tok)
        {
            long ours; string stamp; lock (_notes) { ours = n.Ours; stamp = n.Stamp; }
            bool any = false;
            if (ours >= 0)
            {
                var old = await Stat(from, tok).ConfigureAwait(false); if (old == null) return null;
                if (old.Count > 0 && EngineTools.L(old, "Size") == ours) { if (!Still(n)) return false; if (!await DeleteFile(from, tok).ConfigureAwait(false)) return null; any = true; }
            }
            if (stamp != "")
            {
                var now = await Stat(to, tok).ConfigureAwait(false); if (now == null) return null;
                if (now.Count > 0 && Stamp(now) == stamp) { if (!Still(n)) return false; if (!await DeleteFile(to, tok).ConfigureAwait(false)) return null; any = true; }
            }
            return any;
        }
        /// <summary>Nothing has been created under either name since.</summary>
        bool Still(Note n) { lock (_notes) return !_disposed && _notes.Contains(n) && !_notes.Exists(x => x != n && (Same(x.New, n.Old) || Same(x.New, n.New))); }
        async Task<bool> DeleteFile(string rel, CancellationToken tok)
        { return await _rc.Call("operations/deletefile", new Dictionary<string, object> { { "fs", _fs }, { "remote", rel } }, 30000, tok).ConfigureAwait(false) != null; }
        static string Stamp(Dictionary<string, object> i) { return i == null || i.Count == 0 ? "" : EngineTools.L(i, "Size") + "|" + EngineTools.S(i, "ModTime"); }
        static string Parent(string p) { int i = p.LastIndexOf('/'); return i < 0 ? "" : p.Substring(0, i); }
        static DateTimeOffset Time(Dictionary<string, object> i)
        { DateTimeOffset t; return DateTimeOffset.TryParse(EngineTools.S(i, "ModTime"), CultureInfo.InvariantCulture, DateTimeStyles.None, out t) ? t : DateTimeOffset.MinValue; }
        /// <summary>Null: no answer. Empty: no such file. Only plain files count.</summary>
        async Task<Dictionary<string, object>> Stat(string rel, CancellationToken tok)
        {
            var r = await _rc.Call("operations/stat", new Dictionary<string, object> { { "fs", _fs }, { "remote", rel }, { "opt", new Dictionary<string, object> { { "filesOnly", true } } } }, 20000, tok).ConfigureAwait(false);
            if (r == null) return null;
            object i; return (r.TryGetValue("item", out i) ? i as Dictionary<string, object> : null) ?? new Dictionary<string, object>();
        }
    }
}
