// The lab's throwaway SFTP and FTPS servers, for the app test. They stop when this process does.
using System;
using System.IO;
using System.Text;

namespace CitadelLab
{
    static class TestLab { public static int Slot { get { return 0; } } }

    static class Servers
    {
        static void Main(string[] a)
        {
            if (Console.InputEncoding.GetPreamble().Length > 0) Console.InputEncoding = new UTF8Encoding(false);
            Job.Enter();
            string user = Environment.GetEnvironmentVariable("APPTEST_USER"), login = Environment.GetEnvironmentVariable("APPTEST_LOGIN");
            var s = new SftpServer(a[0], user, login); var f = new FtpsServer(a[0], true, user, login);
            File.WriteAllLines(Path.Combine(a[0], "ready"), new[] { s.Port.ToString(), s.Root, f.Port.ToString(), f.Root });
            System.Threading.Thread.Sleep(-1);
        }
    }
}

