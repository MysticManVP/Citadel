using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Citadel
{
    /// <summary>Asks an SSH server for its identity keys, and nothing else: greeting, list of methods, first half of the
    /// key exchange, goodbye. No user name or password is ever involved. Windows' own ssh-keyscan is no use here: it
    /// offers a key exchange it cannot do, so it fails with every server running a recent OpenSSH.
    /// This only fetches the key for the user to look at. That the server really owns it is proven at every login, where
    /// rclone checks the server's signature against the pinned key.</summary>
    static class SshIdentity
    {
        static readonly string[] Kinds = { "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa" };
        static readonly string[] Exchanges = { "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512" };
        const int Limit = 256 * 1024;

        /// <summary>type -> base64 key. Throws EngineFault when the server cannot be used, IOException when it cannot be reached.</summary>
        public static async Task<Dictionary<string, string>> Fetch(string host, int port, CancellationToken tok)
        {
            var found = new Dictionary<string, string>();
            HashSet<string> offered = null;
            Exception last = null;
            // One key per connection is how SSH works. The first one also tells which kinds the server has.
            foreach (string kind in Kinds)
            {
                if (offered != null && !offered.Contains(kind)) continue;
                try
                {
                    var r = await One(host, port, kind, tok).ConfigureAwait(false);
                    offered = r.Item1;
                    if (r.Item2 != null) found[r.Item2] = r.Item3;
                }
                catch (EngineFault) { if (found.Count > 0) break; throw; }
                catch (OperationCanceledException) { tok.ThrowIfCancellationRequested(); last = new IOException(); if (found.Count > 0) break; }
                catch (Exception e) { tok.ThrowIfCancellationRequested(); last = e; if (offered == null || found.Count > 0) break; }
                // Two are plenty: the preferred one, and another in case the server retires it.
                if (found.Count == 2) break;
            }
            if (found.Count == 0 && last != null) throw last;
            return found;
        }

        /// <summary>What kinds the server has, and the kind and key it presented (null: it does not have this one).</summary>
        static async Task<Tuple<HashSet<string>, string, string>> One(string host, int port, string kind, CancellationToken tok)
        {
            using (var c = await EngineTools.Dial(host, port, 8000, tok).ConfigureAwait(false))
            using (var limit = CancellationTokenSource.CreateLinkedTokenSource(tok))
            using (limit.Token.Register(c.Close))
            {
                limit.CancelAfter(12000);
                try
                {
                    var s = c.GetStream();
                    var hello = Encoding.ASCII.GetBytes("SSH-2.0-Citadel\r\n");
                    await s.WriteAsync(hello, 0, hello.Length, limit.Token).ConfigureAwait(false);
                    await Greeting(s, limit.Token).ConfigureAwait(false);
                    await Send(s, Methods(kind), limit.Token).ConfigureAwait(false);

                    var p = await Next(s, 20, limit.Token).ConfigureAwait(false);
                    int at = 17;
                    var exchanges = Names(p, ref at); var keys = Names(p, ref at);
                    var has = new HashSet<string>(Kinds.Where(k => k == "ssh-rsa" ? keys.Contains("rsa-sha2-512") || keys.Contains("rsa-sha2-256") : keys.Contains(k)));
                    if (!has.Contains(kind)) return Tuple.Create(has, (string)null, (string)null);
                    string x = Exchanges.FirstOrDefault(exchanges.Contains);
                    if (x == null) throw new EngineFault(Fault.Config, "This server only offers outdated encryption, so Citadel did not connect.");

                    await Send(s, FirstHalf(x), limit.Token).ConfigureAwait(false);
                    p = await Next(s, 31, limit.Token).ConfigureAwait(false);
                    at = 1;
                    byte[] key = Text(p, ref at); int inner = 0;
                    string type = Encoding.ASCII.GetString(Text(key, ref inner));
                    if (type != kind) throw new InvalidDataException();
                    return Tuple.Create(has, type, Convert.ToBase64String(key));
                }
                catch (ObjectDisposedException) { tok.ThrowIfCancellationRequested(); throw new IOException(); }
            }
        }

        static async Task Greeting(Stream s, CancellationToken tok)
        {
            // The server may send a few lines of text before the one that counts.
            var line = new StringBuilder(); var one = new byte[1];
            for (int total = 0; total < 16384; total++)
            {
                if (await s.ReadAsync(one, 0, 1, tok).ConfigureAwait(false) == 0) throw new EndOfStreamException();
                if (one[0] != 10) { line.Append((char)one[0]); continue; }
                string l = line.ToString(); line.Clear();
                if (!l.StartsWith("SSH-", StringComparison.Ordinal)) continue;
                if (l.StartsWith("SSH-2.0", StringComparison.Ordinal) || l.StartsWith("SSH-1.99", StringComparison.Ordinal)) return;
                throw new EngineFault(Fault.Config, "This server only offers outdated encryption, so Citadel did not connect.");
            }
            throw new InvalidDataException();
        }

        static byte[] Methods(string kind)
        {
            var o = new MemoryStream(); o.WriteByte(20);
            var cookie = new byte[16]; Fill(cookie); o.Write(cookie, 0, 16);
            string macs = HostKeys.Macs.Replace(' ', ','), ciphers = HostKeys.Ciphers.Replace(' ', ',');
            foreach (string list in new[] { string.Join(",", Exchanges), kind == "ssh-rsa" ? "rsa-sha2-512,rsa-sha2-256" : kind, ciphers, ciphers, macs, macs, "none", "none", "", "" })
                Put(o, Encoding.ASCII.GetBytes(list));
            o.Write(new byte[5], 0, 5);
            return o.ToArray();
        }

        /// <summary>Our public value for the exchange. We never finish it, so nobody needs the secret half: for the first
        /// and last kind any random number is a valid public value, for the middle kind it has to be a real curve point.</summary>
        static byte[] FirstHalf(string exchange)
        {
            var o = new MemoryStream(); o.WriteByte(30);
            if (exchange.StartsWith("curve25519", StringComparison.Ordinal)) { var b = new byte[32]; Fill(b); Put(o, b); }
            else if (exchange.StartsWith("ecdh", StringComparison.Ordinal))
            {
                var curve = exchange.EndsWith("256") ? ECCurve.NamedCurves.nistP256 : exchange.EndsWith("384") ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP521;
                using (var e = ECDsa.Create(curve))
                {
                    var q = e.ExportParameters(false).Q; var b = new byte[1 + q.X.Length + q.Y.Length];
                    b[0] = 4; q.X.CopyTo(b, 1); q.Y.CopyTo(b, 1 + q.X.Length); Put(o, b);
                }
            }
            else
            {
                // Below the prime (which starts with 64 one bits), and with the top bit clear so that it reads as positive.
                var b = new byte[exchange.Contains("group16") ? 512 : 256]; Fill(b); b[0] = (byte)(b[0] & 0x3F | 0x20); Put(o, b);
            }
            return o.ToArray();
        }

        static void Fill(byte[] b) { using (var r = RandomNumberGenerator.Create()) r.GetBytes(b); }
        static void Put(Stream o, byte[] b) { Int(o, b.Length); o.Write(b, 0, b.Length); }
        static void Int(Stream o, int v) { o.WriteByte((byte)(v >> 24)); o.WriteByte((byte)(v >> 16)); o.WriteByte((byte)(v >> 8)); o.WriteByte((byte)v); }
        static int Int(byte[] b, int at) { return b[at] << 24 | b[at + 1] << 16 | b[at + 2] << 8 | b[at + 3]; }
        static byte[] Text(byte[] p, ref int at)
        {
            if (at + 4 > p.Length) throw new InvalidDataException();
            int n = Int(p, at); at += 4;
            if (n < 0 || n > p.Length - at) throw new InvalidDataException();
            var b = new byte[n]; Buffer.BlockCopy(p, at, b, 0, n); at += n;
            return b;
        }
        static HashSet<string> Names(byte[] p, ref int at) { return new HashSet<string>(Encoding.ASCII.GetString(Text(p, ref at)).Split(',')); }

        static Task Send(Stream s, byte[] payload, CancellationToken tok)
        {
            int pad = 8 - (5 + payload.Length) % 8; if (pad < 4) pad += 8;
            var o = new MemoryStream(); Int(o, 1 + payload.Length + pad); o.WriteByte((byte)pad);
            o.Write(payload, 0, payload.Length); o.Write(new byte[pad], 0, pad);
            return s.WriteAsync(o.GetBuffer(), 0, (int)o.Length, tok);
        }
        /// <summary>The next message of the wanted number. Skips the ones that mean nothing.</summary>
        static async Task<byte[]> Next(Stream s, byte wanted, CancellationToken tok)
        {
            for (int i = 0; i < 20; i++)
            {
                var head = await Exactly(s, 4, tok).ConfigureAwait(false);
                int n = Int(head, 0); if (n < 2 || n > Limit) throw new InvalidDataException();
                var b = await Exactly(s, n, tok).ConfigureAwait(false);
                int len = n - 1 - b[0]; if (len < 1) throw new InvalidDataException();
                if (b[1] == wanted) { var p = new byte[len]; Buffer.BlockCopy(b, 1, p, 0, len); return p; }
                if (b[1] == 1) throw new IOException();                              // the server says goodbye
                if (b[1] != 2 && b[1] != 3 && b[1] != 4) throw new InvalidDataException(); // ignore, unimplemented, debug
            }
            throw new InvalidDataException();
        }
        static async Task<byte[]> Exactly(Stream s, int n, CancellationToken tok)
        {
            var b = new byte[n];
            for (int at = 0; at < n;) { int k = await s.ReadAsync(b, at, n - at, tok).ConfigureAwait(false); if (k == 0) throw new EndOfStreamException(); at += k; }
            return b;
        }
    }
}
