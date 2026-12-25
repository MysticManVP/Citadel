using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Citadel
{
    /// <summary>SFTP server identity: fetch, compare, pin.</summary>
    static class HostKeys
    {
        // Strong algorithms only: no SHA-1 signatures, key exchange or MACs, no CBC or RC4.
        public const string Ciphers = "aes128-gcm@openssh.com aes256-gcm@openssh.com chacha20-poly1305@openssh.com aes128-ctr aes192-ctr aes256-ctr";
        public const string Kex = "curve25519-sha256 curve25519-sha256@libssh.org ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521 diffie-hellman-group14-sha256 diffie-hellman-group16-sha512 diffie-hellman-group-exchange-sha256";
        public const string Macs = "hmac-sha2-256-etm@openssh.com hmac-sha2-512-etm@openssh.com hmac-sha2-256 hmac-sha2-512";
        static readonly string[] Preferred = { "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa" };

        /// <summary>type -> base64 key, from known_hosts lines. The host part is ignored: a pin belongs to one saved server.</summary>
        public static Dictionary<string, string> Parse(string lines)
        {
            var d = new Dictionary<string, string>();
            foreach (string l in (lines ?? "").Split('\n'))
            {
                var p = l.Trim().Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (p.Length < 3 || p[0][0] == '#' || p[0][0] == '@' || !Preferred.Contains(p[1])) continue;
                try { Convert.FromBase64String(p[2]); } catch (FormatException) { continue; }
                d[p[1]] = p[2];
            }
            return d;
        }
        public static bool Changed(Dictionary<string, string> pinned, Dictionary<string, string> now)
        {
            bool common = false;
            foreach (var kv in pinned)
            {
                string v; if (!now.TryGetValue(kv.Key, out v)) continue;
                if (v != kv.Value) return true;
                common = true;
            }
            return !common;
        }
        /// <summary>known_hosts text with the address stored only as a salted hash.</summary>
        public static string Format(Dictionary<string, string> keys, string host, int port)
        {
            string h = host.Trim().Trim('[', ']');
            string addr = port == 22 ? (h.Contains(":") ? "[" + h + "]" : h) : "[" + h + "]:" + port;
            var sb = new StringBuilder();
            foreach (string t in Preferred)
            {
                string k; if (!keys.TryGetValue(t, out k)) continue;
                var salt = new byte[20];
                using (var r = RandomNumberGenerator.Create()) r.GetBytes(salt);
                using (var m = new HMACSHA1(salt))
                    sb.Append("|1|").Append(Convert.ToBase64String(salt)).Append('|').Append(Convert.ToBase64String(m.ComputeHash(Encoding.UTF8.GetBytes(addr))))
                      .Append(' ').Append(t).Append(' ').Append(k).Append('\n');
            }
            return sb.ToString();
        }
        public static string Fingerprint(Dictionary<string, string> keys)
        {
            foreach (string t in Preferred)
            {
                string k; if (!keys.TryGetValue(t, out k)) continue;
                using (var s = SHA256.Create())
                    return (t == "ssh-ed25519" ? "ED25519" : t == "ssh-rsa" ? "RSA" : "ECDSA") + " SHA256:" + Convert.ToBase64String(s.ComputeHash(Convert.FromBase64String(k))).TrimEnd('=');
            }
            return "";
        }
        /// <summary>Only ask for key types we have pinned, or the server may offer another type and look changed.</summary>
        public static string Algorithms(Dictionary<string, string> keys)
        {
            var l = new List<string>();
            foreach (string t in Preferred) if (keys.ContainsKey(t)) { if (t == "ssh-rsa") { l.Add("rsa-sha2-512"); l.Add("rsa-sha2-256"); } else l.Add(t); }
            return string.Join(" ", l);
        }

        /// <summary>Reads the first line the server sends, before any login.</summary>
        public static async Task<string> Banner(string host, int port, CancellationToken tok, Action<double> rtt = null)
        {
            try
            {
                using (var c = await EngineTools.Dial(host, port, 8000, tok, rtt).ConfigureAwait(false))
                using (tok.Register(c.Close))
                {
                    var s = c.GetStream(); var b = new byte[2048]; int n = 0;
                    var end = Task.Delay(8000);
                    while (n < b.Length)
                    {
                        var rd = s.ReadAsync(b, n, b.Length - n);
                        if (await Task.WhenAny(rd, end).ConfigureAwait(false) != rd) { EngineTools.Forget(rd); throw new EngineFault(Fault.Protocol, "Something answered, but it is not an SFTP server. Check the port number."); }
                        int k = await rd.ConfigureAwait(false);
                        if (k == 0) break;
                        n += k;
                        foreach (string l in Encoding.ASCII.GetString(b, 0, n).Split('\n').Reverse().Skip(1).Reverse())
                            if (l.StartsWith("SSH-")) return l.Trim();
                    }
                    if (n == 0) throw new EngineFault(Fault.Network, "The server closed the connection straight away. It may be busy, or may be blocking this PC.");
                    throw new EngineFault(Fault.Protocol, "Something answered, but it is not an SFTP server. Check the port number.");
                }
            }
            catch (Exception e)
            {
                tok.ThrowIfCancellationRequested();
                if (e is EngineFault) throw;
                throw EngineErrors.FromSocket(e);
            }
        }

        public static async Task<Dictionary<string, string>> Scan(string host, int port, CancellationToken tok)
        {
            string exe = Path.Combine(Environment.SystemDirectory, @"OpenSSH\ssh-keyscan.exe");
            if (!File.Exists(exe)) throw new EngineFault(Fault.Config, "Windows' OpenSSH Client is not installed. Add it in Windows Settings > System > Optional features.");
            string h = host.Trim().Trim('[', ']');
            if (h.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch) || ch == ',' || ch == '/')) throw new EngineFault(Fault.Config, "That server address is not valid.");
            var o = new StringBuilder();
            // The address goes in on stdin, so it is not visible in the process list.
            using (var c = new Child(exe, "-T 8 -t ed25519,ecdsa,rsa -p " + port + " -f -", null, null, Encoding.ASCII.GetBytes(new System.Globalization.IdnMapping().GetAsciiSafe(h) + "\n"), o))
            {
                await c.WaitExit(20000, tok).ConfigureAwait(false);
                var k = Parse(o.ToString());
                if (k.Count == 0) throw new EngineFault(Fault.Network, "The server did not present an identity key that Citadel can verify, so it did not log in.");
                return k;
            }
        }
        static string GetAsciiSafe(this System.Globalization.IdnMapping m, string h)
        { try { return h.All(ch => ch < 128) ? h : m.GetAscii(h); } catch (ArgumentException) { return "invalid.invalid"; } }
    }

    sealed class CertInfo
    {
        public byte[] Raw; public SslPolicyErrors Errors; public bool Tls12;
        public string Pem { get { return Certs.ToPem(Raw); } }
        public string Fingerprint { get { using (var s = SHA256.Create()) return BitConverter.ToString(s.ComputeHash(Raw)).Replace('-', ':'); } }
    }

    static class Certs
    {
        public const SslProtocols Tls12 = SslProtocols.Tls12, Tls12Or13 = SslProtocols.Tls12 | (SslProtocols)12288;

        public static string ToPem(byte[] raw)
        { return "-----BEGIN CERTIFICATE-----\n" + Convert.ToBase64String(raw, Base64FormattingOptions.InsertLineBreaks).Replace("\r", "") + "\n-----END CERTIFICATE-----\n"; }
        public static byte[] FromPem(string pem)
        {
            string s = pem ?? ""; const string A = "-----BEGIN CERTIFICATE-----", B = "-----END CERTIFICATE-----";
            int a = s.IndexOf(A, StringComparison.Ordinal), b = a < 0 ? -1 : s.IndexOf(B, a, StringComparison.Ordinal);
            if (b < 0) return null;
            try { return Convert.FromBase64String(s.Substring(a + A.Length, b - a - A.Length)); } catch (FormatException) { return null; }
        }
        public static bool Same(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int d = 0; for (int i = 0; i < a.Length; i++) d |= a[i] ^ b[i];
            return d == 0;
        }

        /// <summary>One line, CR/LF stripped, read byte by byte so nothing past it is consumed.</summary>
        public static async Task<string> ReadLine(Stream s, CancellationToken tok)
        {
            var sb = new List<byte>(); var b = new byte[1];
            while (sb.Count < 8192)
            {
                if (await s.ReadAsync(b, 0, 1, tok).ConfigureAwait(false) == 0) throw new EndOfStreamException();
                if (b[0] == 10) return Encoding.ASCII.GetString(sb.ToArray()).TrimEnd('\r');
                sb.Add(b[0]);
            }
            throw new InvalidDataException();
        }
        public static async Task<string> ReadReply(Stream s, CancellationToken tok)
        {
            string l = await ReadLine(s, tok).ConfigureAwait(false);
            if (l.Length < 3) throw new InvalidDataException();
            string code = l.Substring(0, 3);
            if (l.Length > 3 && l[3] == '-')
                for (int i = 0; i < 200; i++) { l = await ReadLine(s, tok).ConfigureAwait(false); if (l.StartsWith(code + " ")) break; }
            return code;
        }
        /// <summary>Asks for encryption. Anything but a clear yes ends the attempt: there is no plain fallback.</summary>
        public static async Task StartTls(Stream s, CancellationToken tok)
        {
            string g = await ReadReply(s, tok).ConfigureAwait(false);
            if (g == "421") throw new EngineFault(Fault.Busy, "The server says it has too many connections open. Citadel will try again with fewer.");
            if (g != "220") throw new EngineFault(Fault.Network, "The server is not accepting connections right now.");
            var cmd = Encoding.ASCII.GetBytes("AUTH TLS\r\n");
            await s.WriteAsync(cmd, 0, cmd.Length, tok).ConfigureAwait(false);
            if (await ReadReply(s, tok).ConfigureAwait(false) != "234")
                throw new EngineFault(Fault.Config, "This server does not offer encryption. Citadel never sends passwords or files unencrypted, so it did not log in.");
        }

        /// <summary>Looks at the certificate without sending any login details.</summary>
        public static async Task<CertInfo> Fetch(ServerConfig c, CancellationToken tok, Action<double> rtt = null)
        {
            try { return await Fetch(c, Tls12, tok, rtt).ConfigureAwait(false); }
            catch (AuthenticationException) { }
            catch (IOException) { }
            tok.ThrowIfCancellationRequested();
            try { return await Fetch(c, Tls12Or13, tok, rtt).ConfigureAwait(false); }
            catch (Exception e)
            {
                tok.ThrowIfCancellationRequested();
                if (e is EngineFault) throw;
                throw new EngineFault(e is AuthenticationException ? Fault.Protocol : Fault.Network, "A secure connection could not be set up. The server may need another port or connection type (explicit or implicit), or offer only outdated encryption.");
            }
        }
        static async Task<CertInfo> Fetch(ServerConfig c, SslProtocols p, CancellationToken tok, Action<double> rtt)
        {
            TcpClient t;
            try { t = await EngineTools.Dial(c.Host, c.Port, 8000, tok, rtt).ConfigureAwait(false); }
            catch (OperationCanceledException) { throw; }
            catch (Exception e) { throw EngineErrors.FromSocket(e); }
            using (var limit = CancellationTokenSource.CreateLinkedTokenSource(tok))
            using (t) using (limit.Token.Register(t.Close))
            {
                limit.CancelAfter(10000);
                try
                {
                    Stream s = t.GetStream();
                    if (c.Protocol == Protocol.FtpsExplicit) await StartTls(s, limit.Token).ConfigureAwait(false);
                    else if (t.Client.Poll(400000, SelectMode.SelectRead) && t.Client.Available > 0)
                        // With implicit encryption the client speaks first. A greeting in plain text means this is not such a port.
                        throw new EngineFault(Fault.Protocol, "This server does not use implicit encryption on this port, so Citadel did not log in. Try the explicit connection type, usually port 21.");
                    CertInfo r = null;
                    using (var ssl = new SslStream(s, false, (o, cert, chain, err) => { if (cert != null) r = new CertInfo { Raw = cert.GetRawCertData(), Errors = err, Tls12 = p == Tls12 }; return cert != null; }))
                    {
                        await ssl.AuthenticateAsClientAsync(c.Host.Trim(), null, p, false).ConfigureAwait(false);
                        if (r == null) throw new AuthenticationException();
                        return r;
                    }
                }
                catch (Exception e)
                {
                    tok.ThrowIfCancellationRequested();
                    if (limit.IsCancellationRequested) throw new EngineFault(Fault.Protocol, "The server answered but did not set up a secure connection. Check the port and the connection type (explicit or implicit).");
                    if (e is ObjectDisposedException || e is EndOfStreamException || e is SocketException || e is InvalidDataException) throw new IOException();
                    throw;
                }
            }
        }
    }
}
