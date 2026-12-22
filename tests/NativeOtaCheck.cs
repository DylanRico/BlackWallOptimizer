using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Blackwall;

internal static class NativeOtaCheck
{
    private static int checks;
    private static void Check(bool value, string label) { if (!value) throw new Exception(label); checks++; }
    private static void Reject(Action action, string label)
    {
        bool failed = false; try { action(); } catch { failed = true; } Check(failed, label);
    }
    private static void RejectWith(Action action, Func<Exception, bool> expected, string label)
    {
        Exception failure = null; try { action(); } catch (Exception ex) { failure = ex; }
        Check(failure != null && expected(failure), label + (failure == null ? " (unexpected success)" : " (" + failure.GetType().Name + ")"));
    }
    private static byte[] Sign(RSACryptoServiceProvider rsa, Dictionary<string, object> payload)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(OtaProtocol.Json.Serialize(payload));
        return Encoding.UTF8.GetBytes(OtaProtocol.Json.Serialize(new { payload = Convert.ToBase64String(bytes), signature = Convert.ToBase64String(rsa.SignData(bytes, "SHA256")) }));
    }
    private static Dictionary<string, object> Payload(string path, string version)
    {
        return new Dictionary<string, object> { { "schemaVersion", 1 }, { "appVersion", version }, { "binary", new Dictionary<string, object> { { "url", "https://example.invalid/Blackwall.exe" }, { "sha256", OtaProtocol.HashFile(path) }, { "size", new FileInfo(path).Length } } }, { "changelog", new[] { "Prueba local de contrato OTA" } } };
    }
    private static void Wait(Func<bool> condition, string label)
    {
        var watch = Stopwatch.StartNew(); while (!condition()) { if (watch.ElapsedMilliseconds > 35000) throw new Exception(label); Thread.Sleep(50); }
    }
    private static void CompileHost(string project, string folder, string version, bool fail)
    {
        Directory.CreateDirectory(folder);
        string source = Path.Combine(folder, "Host.cs");
        File.WriteAllText(source, "using System; using System.IO; using System.Threading; using Blackwall; [assembly:System.Reflection.AssemblyVersion(\"" + version + ".0\")] class Host { static void Main(string[] args) { OtaInstaller.TestRoot = @\"" + OtaInstaller.Root + "\"; if(args.Length>0 && args[0]==\"--ota-install\") { Environment.ExitCode=OtaInstaller.Run(args); return; } if(args.Length>0 && args[0]==\"--ota-prepared\") { Environment.ExitCode=OtaInstaller.RunPrepared(args); return; } if(args.Length==2 && args[0]==\"--wait\") { for(int i=0;i<600 && !File.Exists(Path.Combine(args[1],\"finish\"));i++) Thread.Sleep(50); return; } if(args.Length==2 && args[0]==\"--parent\") { try { OtaInstaller.Start(args[1]).GetAwaiter().GetResult(); } catch { Environment.ExitCode=3; } return; } if(args.Length>0 && args[0]==\"--ota-health\") { " + (fail ? "Environment.ExitCode=4; return;" : "OtaInstaller.ReportHealthy(args); Thread.Sleep(4000);") + " } } }");
        string compiler = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"Microsoft.NET\Framework64\v4.0.30319\csc.exe");
        string arguments = "/nologo /target:exe /out:" + OtaInstaller.Quote(Path.Combine(folder, "Host.exe")) + " /r:System.Web.Extensions.dll /resource:" + OtaInstaller.Quote(Path.Combine(project, "test-public.xml")) + ",update-public-key.xml" + " /resource:" + OtaInstaller.Quote(Path.Combine(project, "padding.bin")) + ",padding" + " " + OtaInstaller.Quote(source) + " " + OtaInstaller.Quote(Path.Combine(project, "OtaUpdate.cs"));
        using (var process = Process.Start(new ProcessStartInfo(compiler, arguments) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true }))
        {
            string output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd(); process.WaitForExit();
            Check(process.ExitCode == 0, "Compile isolated host: " + output);
        }
    }
    private static void ProcessUpdate(string fixture, string candidate, RSACryptoServiceProvider rsa, bool healthy)
    {
        string targetFolder = Path.Combine(fixture, Guid.NewGuid().ToString("N")); Directory.CreateDirectory(targetFolder);
        string target = Path.Combine(targetFolder, "Host.exe"); File.Copy(Path.Combine(fixture, "old", "Host.exe"), target);
        string previousHash = OtaProtocol.HashFile(target);
        string stage = OtaInstaller.NewStage();
        File.Copy(candidate, Path.Combine(stage, "Blackwall.exe"));
        File.WriteAllBytes(Path.Combine(stage, "update.json"), Sign(rsa, Payload(candidate, "1.3.1")));
        using (var parent = Process.Start(new ProcessStartInfo(target, "--parent " + OtaInstaller.Quote(stage)) { UseShellExecute = false, CreateNoWindow = true }))
        {
            Check(parent.WaitForExit(15000) && parent.ExitCode == 0, "Parent hands off after the worker readiness handshake");
        }
        Wait(() => File.Exists(Path.Combine(stage, "result.txt")), "Updater result timeout");
        string result = OtaInstaller.TryReadSignal(Path.Combine(stage, "result.txt")) ?? "";
        Check(result.StartsWith(healthy ? "OK:" : "ERROR:"), "Worker reports the real outcome: " + result);
        using (var unlocked = OtaInstaller.AcquireStageLock(stage)) Check(unlocked != null, "Result is not published until the worker releases stage.lock");
        Check(OtaProtocol.HashFile(target) == (healthy ? OtaProtocol.HashFile(candidate) : previousHash), healthy ? "Signed test app replaces the copy and confirms health" : "Failed startup restores the previous test app");
        Check(Directory.GetFiles(targetFolder, healthy ? "*.previous.*" : "*.failed.*").Length == 1, "Recovery artifact is retained");
        if (healthy) Check(Directory.GetFiles(targetFolder, "*.lock").Length == 0, "A finished update leaves no lock files next to the executable");
    }
    private static void RejectedProcessUpdate(string fixture, string candidate, RSACryptoServiceProvider rsa, string version, bool cancel)
    {
        string folder = Path.Combine(fixture, Guid.NewGuid().ToString("N")); Directory.CreateDirectory(folder);
        string target = Path.Combine(folder, "Host.exe"); File.Copy(Path.Combine(fixture, "old", "Host.exe"), target);
        string original = OtaProtocol.HashFile(target), stage = OtaInstaller.NewStage();
        File.Copy(candidate, Path.Combine(stage, "Blackwall.exe"));
        File.WriteAllBytes(Path.Combine(stage, "update.json"), Sign(rsa, Payload(candidate, version)));
        if (cancel) File.WriteAllText(Path.Combine(stage, "cancelled"), "1");
        using (var parent = Process.Start(new ProcessStartInfo(target, "--parent " + OtaInstaller.Quote(stage)) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true }))
        {
            Check(parent.WaitForExit(15000), "Rejected handoff is bounded");
        }
        Wait(() => File.Exists(Path.Combine(stage, "result.txt")), "Rejected update result timeout");
        Check((OtaInstaller.TryReadSignal(Path.Combine(stage, "result.txt")) ?? "").StartsWith("ERROR:") && OtaProtocol.HashFile(target) == original, cancel ? "Cancelled handoff never mutates the test installation" : "Worker rejects same-version replay before replacement");
    }
    private static void ConcurrentWorkers(string fixture, string candidate, RSACryptoServiceProvider rsa)
    {
        string target = Path.Combine(fixture, "old", "Host.exe"), stage = OtaInstaller.NewStage();
        string token = Guid.NewGuid().ToString("N"), result = Path.Combine(stage, "result.txt");
        File.Copy(candidate, Path.Combine(stage, "Blackwall.exe"));
        File.WriteAllBytes(Path.Combine(stage, "update.json"), Sign(rsa, Payload(candidate, "1.3.1")));
        File.WriteAllText(Path.Combine(stage, "cancelled"), "1");
        using (var parent = Process.Start(new ProcessStartInfo(target, "--wait " + OtaInstaller.Quote(stage)) { UseShellExecute = false, CreateNoWindow = true }))
        {
            string command = "--ota-install " + OtaInstaller.Quote(stage) + " " + parent.Id + " ";
            using (var owner = Process.Start(new ProcessStartInfo(target, command + token) { UseShellExecute = false, CreateNoWindow = true }))
            {
                try
                {
                    Wait(() => OtaInstaller.TryReadSignal(Path.Combine(stage, "ready")) == token, "First worker readiness timeout");
                    using (var second = Process.Start(new ProcessStartInfo(target, command + Guid.NewGuid().ToString("N")) { UseShellExecute = false, CreateNoWindow = true }))
                        Check(second.WaitForExit(5000) && second.ExitCode != 0 && !owner.HasExited && !File.Exists(result), "Competing worker cannot publish a result while the first owns the stage");
                }
                finally { File.WriteAllText(Path.Combine(stage, "finish"), "1"); }
                Check(owner.WaitForExit(10000) && owner.ExitCode != 0 && (OtaInstaller.TryReadSignal(result) ?? "").Contains("cancelada"), "Only the owner publishes its cancellation after releasing the stage");
            }
        }
    }
    private static void PreparedProcessUpdate(string fixture, string candidate, RSACryptoServiceProvider rsa, bool invalid, bool cancel)
    {
        string folder = Path.Combine(fixture, Guid.NewGuid().ToString("N")); Directory.CreateDirectory(folder);
        string target = Path.Combine(folder, "Host.exe"); File.Copy(Path.Combine(fixture, "old", "Host.exe"), target);
        string original = OtaProtocol.HashFile(target), stage = OtaInstaller.NewStage();
        File.Copy(candidate, Path.Combine(stage, "Blackwall.exe"));
        File.WriteAllBytes(Path.Combine(stage, "update.json"), Sign(rsa, Payload(candidate, "1.3.1")));
        string token = Guid.NewGuid().ToString("N");
        using (var parent = Process.Start(new ProcessStartInfo(target, "--wait " + OtaInstaller.Quote(stage)) { UseShellExecute = false, CreateNoWindow = true }))
        using (var helper = Process.Start(new ProcessStartInfo(target, "--ota-prepared " + OtaInstaller.Quote(stage) + " 1.3.1 " + (invalid ? new string('a', 64) : OtaProtocol.HashFile(candidate)) + " " + parent.Id + " " + token) { UseShellExecute = false, CreateNoWindow = true }))
        {
            if (invalid)
            {
                Check(helper.WaitForExit(15000) && helper.ExitCode != 0 && !File.Exists(Path.Combine(stage, "prepared-ready")), "unmatched prepared hash is rejected before closing the original");
                Check(!parent.HasExited && OtaProtocol.HashFile(target) == original, "rejected prepared handoff leaves the original running and unchanged");
                File.WriteAllText(Path.Combine(stage, "finish"), "1");
                Check(parent.WaitForExit(5000), "test parent exits on its own signal");
                return;
            }
            Wait(() => File.Exists(Path.Combine(stage, "prepared-ready")) || helper.HasExited, "Prepared helper readiness timeout");
            Check(!helper.HasExited && OtaInstaller.TryReadSignal(Path.Combine(stage, "prepared-ready")) == token, "prepared helper verifies package before reporting readiness");
            Check(!parent.HasExited && OtaProtocol.HashFile(target) == original, "original stays running and unchanged while handoff is prepared");
            if (cancel) File.WriteAllText(Path.Combine(stage, "cancelled"), "1");
            File.WriteAllText(Path.Combine(stage, "finish"), "1");
            Check(parent.WaitForExit(5000) && helper.WaitForExit(15000), "prepared helper waits for original to close");
            if (cancel)
            {
                Check(helper.ExitCode != 0 && OtaProtocol.HashFile(target) == original && !File.Exists(Path.Combine(stage, "result.txt")), "cancellation before replacement preserves the original executable");
                Check(!File.Exists(Path.Combine(stage, "Blackwall.exe")) && !File.Exists(Path.Combine(stage, "update.json")), "cancelled prepared handoff cleans temporary staging files");
                return;
            }
            Check(helper.ExitCode == 0, "verified helper launches installer after original exits");
        }
        Wait(() => File.Exists(Path.Combine(stage, "result.txt")), "Prepared worker result timeout");
        Check((OtaInstaller.TryReadSignal(Path.Combine(stage, "result.txt")) ?? "").StartsWith("OK:") && OtaProtocol.HashFile(target) == OtaProtocol.HashFile(candidate), "prepared update installs verified candidate after the original exits");
    }
    private static void Recovery(string fixture)
    {
        var recover = typeof(OtaInstaller).GetMethod("RecoverInterrupted");
        Check(recover != null, "Interrupted OTA recovery is available at startup");
        string folder = Path.Combine(fixture, "recovery"); Directory.CreateDirectory(folder);
        string target = Path.Combine(folder, "app.exe"), backup = target + ".previous." + Guid.NewGuid().ToString("N");
        string state = target + ".ota-state.json";
        Action<string, string, string> write = (status, path, expectedHash) => { if (File.Exists(state)) File.SetAttributes(state, FileAttributes.Normal); File.WriteAllText(state, OtaProtocol.Json.Serialize(new { state = status, backup = path, previousHash = expectedHash, version = "1.4.7" })); };
        Func<string> run = () => (string)recover.Invoke(null, new object[] { target });
        File.WriteAllText(target, "new"); File.WriteAllText(backup, "previous");
        string hash = OtaProtocol.HashFile(backup);
        write("installed", backup, new string('a', 64));
        Check(!String.IsNullOrEmpty(run()) && File.ReadAllText(target) == "new" && File.Exists(backup), "Mismatched backup is reported and left intact");
        write("installed", Path.Combine(fixture, Path.GetFileName(backup)), hash);
        Check(!String.IsNullOrEmpty(run()) && File.ReadAllText(target) == "new", "Backup outside the executable directory is rejected");
        write("healthy", backup, hash);
        string leftover = target + ".previous." + Guid.NewGuid().ToString("N"), failed = target + ".failed." + Guid.NewGuid().ToString("N");
        File.WriteAllText(leftover, "older"); File.WriteAllText(failed, "failed"); File.WriteAllText(target + ".ota.lock", ""); File.WriteAllText(target + ".ota-session.lock", "");
        Check(run() == null && File.ReadAllText(target) == "new", "Healthy state is not rolled back");
        Check(File.Exists(backup) && !File.Exists(leftover) && !File.Exists(failed), "Startup after a healthy update keeps only the recorded backup");
        Check(!File.Exists(target + ".ota.lock") && !File.Exists(target + ".ota-session.lock"), "Startup removes lock files left by older versions");
        Check((File.GetAttributes(backup) & FileAttributes.Hidden) != 0 && (File.GetAttributes(state) & FileAttributes.Hidden) != 0, "Startup hides the backup and update state");
        var tidy = typeof(OtaInstaller).GetMethod("Tidy", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
        Exception tidyFailure = null;
        try { tidy.Invoke(null, new object[] { Path.Combine(fixture, "missing-folder", "app.exe"), null }); } catch (Exception ex) { tidyFailure = ex; }
        Check(tidyFailure == null, "Cleanup problems never fail an update or a start");
        write("installed", backup, hash);
        using (var locked = File.Open(target + ".ota.lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
            Check(!String.IsNullOrEmpty(run()) && File.ReadAllText(target) == "new", "Active installation is not interrupted");
        File.SetAttributes(state, File.GetAttributes(state) | FileAttributes.Hidden); File.SetAttributes(backup, File.GetAttributes(backup) | FileAttributes.Hidden);
        Check(!String.IsNullOrEmpty(run()) && File.ReadAllText(target) == "previous", "Interrupted installation restores matching previous bytes, even from hidden files");
        Check(File.ReadAllText(state).Contains("rolled-back"), "Recovery records rolled-back state");
        // Cut before the swap: the executable is still the previous version and no backup exists yet. Nothing to
        // recover, and the warning must not come back on every start.
        string never = target + ".previous." + Guid.NewGuid().ToString("N");
        write("prepared", never, OtaProtocol.HashFile(target));
        Check(run() == null && File.ReadAllText(target) == "previous" && File.ReadAllText(state).Contains("rolled-back") && run() == null, "An update cut before the swap is closed quietly, once");
        string live = Path.Combine(folder, "live.exe"), liveBackup = live + ".previous." + Guid.NewGuid().ToString("N"), result = Path.Combine(folder, "live-result.txt");
        File.Copy(Process.GetCurrentProcess().MainModule.FileName, live); File.WriteAllText(liveBackup, "previous live executable");
        File.WriteAllText(live + ".ota-state.json", OtaProtocol.Json.Serialize(new { state = "installed", backup = liveBackup, previousHash = OtaProtocol.HashFile(liveBackup), version = "1.4.7" }));
        using (var child = Process.Start(new ProcessStartInfo(live, "--recovery-process " + OtaInstaller.Quote(result)) { UseShellExecute = false, CreateNoWindow = true }))
            Check(child.WaitForExit(10000) && child.ExitCode == 0 && File.Exists(result) && File.ReadAllText(result).StartsWith("Se recuperó") && File.ReadAllText(live) == "previous live executable", "Recovery replaces a running executable and reports restart");
        string real = Path.Combine(fixture, "reparse-real"), link = Path.Combine(fixture, "reparse-link"); Directory.CreateDirectory(real);
        using (var junction = Process.Start(new ProcessStartInfo("cmd.exe", "/c mklink /J " + OtaInstaller.Quote(link) + " " + OtaInstaller.Quote(real)) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true }))
            Check(junction.WaitForExit(10000) && junction.ExitCode == 0, "Create isolated junction for reparse check");
        string linkedTarget = Path.Combine(link, "app.exe"), linkedBackup = linkedTarget + ".previous." + Guid.NewGuid().ToString("N");
        File.WriteAllText(linkedTarget, "new"); File.WriteAllText(linkedBackup, "previous");
        File.WriteAllText(linkedTarget + ".ota-state.json", OtaProtocol.Json.Serialize(new { state = "installed", backup = linkedBackup, previousHash = OtaProtocol.HashFile(linkedBackup), version = "1.4.7" }));
        Check(!String.IsNullOrEmpty((string)recover.Invoke(null, new object[] { linkedTarget })) && File.ReadAllText(linkedTarget) == "new" && File.Exists(linkedBackup), "A reparse-point ancestor is reported without replacing the executable");
        File.WriteAllText(target, "new"); File.SetAttributes(state, FileAttributes.Normal); File.WriteAllText(state, "{broken");
        Check(!String.IsNullOrEmpty(run()) && File.ReadAllText(target) == "new", "Malformed state is reported without modifying the executable");
    }
    private static void Network(string baseUrl, string thumbprint, string folder)
    {
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        Directory.CreateDirectory(folder);
        Func<string, long, long, string> fetch = (route, maximum, expected) =>
        {
            string path = Path.Combine(folder, Guid.NewGuid().ToString("N"));
            OtaDownload.Fetch(baseUrl + route, path, maximum, expected, null, CancellationToken.None).GetAwaiter().GetResult(); return path;
        };
        RejectWith(() => fetch("manifest", 262144, 0), ex => ex is WebException && (((WebException)ex).Status == WebExceptionStatus.TrustFailure || ((WebException)ex).Status == WebExceptionStatus.SecureChannelFailure), "Production transport rejects the untrusted TLS certificate");
        // Test process only: trust this ephemeral local certificate, never all certificates.
        ServicePointManager.ServerCertificateValidationCallback = (sender, cert, chain, errors) => { if (cert == null || ((HttpWebRequest)sender).RequestUri.Host != "127.0.0.1") return false; using (var sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(cert.GetRawCertData())).Replace("-", "") == thumbprint; };
        var release = OtaProtocol.Verify(File.ReadAllBytes(fetch("manifest", 262144, 0)), OtaProtocol.PublicKey());
        string binary = Path.Combine(folder, "verified-binary.exe");
        long transferred = 0;
        OtaDownload.Fetch(release.Url, binary, 104857600, release.Size, (count, total) => transferred = count, CancellationToken.None).GetAwaiter().GetResult();
        OtaProtocol.VerifyBinary(binary, release); Check(true, "Real HTTPS transport downloads and verifies a Postman-served signed package");
        Check(transferred == release.Size, "Download progress reflects actual bytes");
        RejectWith(() => OtaProtocol.Verify(File.ReadAllBytes(fetch("tampered", 262144, 0)), OtaProtocol.PublicKey()), ex => ex is InvalidDataException, "Tampered remote envelope is rejected");
        RejectWith(() => fetch("oversize", 32, 0), ex => ex is InvalidDataException, "Response size is bounded");
        Reject(() => fetch("truncated", 104857600, release.Size), "Interrupted download cannot be accepted");
        RejectWith(() => fetch("failure", 262144, 0), ex => ex is WebException && ((WebException)ex).Status == WebExceptionStatus.ProtocolError, "HTTP 500 is propagated as failure");
        RejectWith(() => fetch("downgrade", 262144, 0), ex => ex is InvalidDataException && ex.Message.Contains("HTTPS"), "HTTPS-to-HTTP redirects are rejected");
        RejectWith(() => fetch("loop", 262144, 0), ex => ex is InvalidDataException && ex.Message.Contains("redirecciones"), "Redirect loops are bounded");
        var timeout = Stopwatch.StartNew();
        RejectWith(() => fetch("slow", 262144, 0), ex => ex is WebException && ((WebException)ex).Status == WebExceptionStatus.Timeout, "Unresponsive server times out");
        Check(timeout.ElapsedMilliseconds >= 14000 && timeout.ElapsedMilliseconds < 24000, "Server timeout is bounded near the configured 15 seconds");
        ServicePointManager.ServerCertificateValidationCallback = null;
    }
    public static int Main(string[] args)
    {
        string updates = null;
        try
        {
            if (args.Length == 4 && args[0] == "--network-fixture")
            {
                Directory.CreateDirectory(args[3]);
                using (var key = new RSACryptoServiceProvider(3072))
                {
                    key.PersistKeyInCsp = false;
                    string binary = Path.Combine(Path.GetFullPath(args[1]), "Blackwall.exe");
                    string version = System.Reflection.AssemblyName.GetAssemblyName(binary).Version.ToString(3);
                    var data = Payload(binary, version); ((Dictionary<string, object>)data["binary"])["url"] = args[2] + "binary";
                    File.WriteAllBytes(Path.Combine(args[3], "update.json"), Sign(key, data));
                    File.WriteAllText(Path.Combine(args[3], "test-public.xml"), key.ToXmlString(false));
                    File.Copy(binary, Path.Combine(args[3], "Blackwall.exe"));
                }
                return 0;
            }
            if (args.Length == 2 && args[0] == "--recovery-process") { File.WriteAllText(args[1], OtaInstaller.RecoverInterrupted(Process.GetCurrentProcess().MainModule.FileName) ?? ""); return 0; }
            if (args.Length == 4 && args[0] == "--network") { Network(args[1], args[2], args[3]); Console.WriteLine("PASS: " + checks + " OTA HTTPS/Postman checks."); return 0; }
            string package = Path.GetFullPath(args[0]), project = Path.GetFullPath(args[1]), fixture = Path.GetFullPath(args[2]); Directory.CreateDirectory(fixture);
            updates = Path.Combine(fixture, "updates-" + Guid.NewGuid().ToString("N"));
            OtaInstaller.TestRoot = updates;
            byte[] envelope = File.ReadAllBytes(Path.Combine(package, "update.json"));
            var release = OtaProtocol.Verify(envelope, OtaProtocol.PublicKey());
            string payload = Path.Combine(package, "Blackwall.exe");
            OtaProtocol.VerifyBinary(payload, release); Check(true, "Prepared package signature, PE version, size and SHA256 agree");
            foreach (string bad in new[] { "", "1.2", "01.2.3", "1.2.3.4", "65535.0.0", "v1.2.3", "1.2.3-beta" }) Reject(() => OtaProtocol.ParseVersion(bad), "Reject malformed version " + bad);
            foreach (string bad in new[] { "http://example.invalid", "https://user:password@example.invalid", "https://example.invalid/#fragment", "file:///C:/test" }) Reject(() => OtaProtocol.Https(bad), "Reject unsafe URL");
            Reject(() => OtaProtocol.Verify(Encoding.UTF8.GetBytes("{\"appVersion\":\"999.0.0\"}"), OtaProtocol.PublicKey()), "Unsigned legacy manifest is rejected");
            Reject(() => OtaProtocol.Verify(new byte[262145], OtaProtocol.PublicKey()), "Oversize manifest rejected before parsing");
            using (var expiryKey = new RSACryptoServiceProvider(3072))
            {
                expiryKey.PersistKeyInCsp = false;
                var expiryData = Payload(payload, release.Version);
                expiryData["expires"] = "2000-01-01T00:00:00Z";
                RejectWith(() => OtaProtocol.Verify(Sign(expiryKey, expiryData), expiryKey.ToXmlString(false)), ex => ex is InvalidDataException && ex.Message.Contains("caduc"), "Expired signed manifest is rejected with a clear message");
                expiryData["expires"] = "2999-01-01T00:00:00Z";
                Check(OtaProtocol.Verify(Sign(expiryKey, expiryData), expiryKey.ToXmlString(false)).Hash == release.Hash, "Unexpired signed manifest is accepted");
                expiryData["expires"] = "2999-01-01";
                Reject(() => OtaProtocol.Verify(Sign(expiryKey, expiryData), expiryKey.ToXmlString(false)), "Expiry must be an ISO-8601 UTC timestamp");
            }
            if (args.Length == 4 && args[3] == "--manifest-only") { Console.WriteLine("PASS: " + checks + " OTA manifest checks."); return 0; }
            Recovery(fixture);
            string cleanupStage = OtaInstaller.NewStage();
            File.WriteAllText(Path.Combine(cleanupStage, "update.json"), "fixture");
            File.WriteAllText(Path.Combine(cleanupStage, "unknown-user-file.txt"), "keep");
            OtaInstaller.CleanStage(cleanupStage);
            Check(!File.Exists(Path.Combine(cleanupStage, "update.json")) && File.Exists(Path.Combine(cleanupStage, "unknown-user-file.txt")), "cleanup deletes only known stage files and preserves unknown content");
            File.Delete(Path.Combine(cleanupStage, "unknown-user-file.txt")); Directory.Delete(cleanupStage);

            // Cross-account elevation validation, target write probe, and orphan stage cleanup
            OtaInstaller.EnsureSameInteractiveAccount(null, @"PC\Admin");
            OtaInstaller.EnsureSameInteractiveAccount(@"PC\Admin", @"PC\Admin");
            Check(true, "same account or missing session account passes OTA account check");
            RejectWith(() => OtaInstaller.EnsureSameInteractiveAccount(@"PC\Usuario", @"PC\Admin"), ex => ex is InvalidOperationException && ex.Message.Contains("PC\\Usuario") && ex.Message.Contains("PC\\Admin"), "different elevated account is rejected before downloading OTA");
            RejectWith(() => OtaInstaller.CheckStage(Path.Combine(Path.GetPathRoot(OtaInstaller.Root), "OtherProfile", "AppData", "Local", "Blackwall", "Updates", Guid.NewGuid().ToString("N"))), ex => ex is InvalidDataException && ex.Message.Contains("otra cuenta"), "stage belonging to another user profile is rejected with a clear message");

            string writableDir = Path.Combine(fixture, "writable-check"); Directory.CreateDirectory(writableDir);
            OtaInstaller.EnsureTargetWritable(Path.Combine(writableDir, "Blackwall.exe"));
            Check(Directory.GetFiles(writableDir, ".blackwall-ota-write-test.*").Length == 0, "target write probe succeeds and removes its temporary file");
            RejectWith(() => OtaInstaller.EnsureTargetWritable(Path.Combine(fixture, "does-not-exist", "Blackwall.exe")), ex => ex is IOException, "missing target directory fails write check clearly");
            RejectWith(() => OtaInstaller.EnsureTargetWritable(Path.Combine(writableDir, "Blackwall.exe"), probe => { throw new UnauthorizedAccessException("denied"); }), ex => ex is UnauthorizedAccessException && ex.Message.Contains("permisos de escritura"), "existing target without write permissions fails with clear message");
            RejectWith(() => OtaInstaller.EnsureTargetWritable(Path.Combine(writableDir, "Blackwall.exe"), probe => { throw new IOException("read-only media"); }), ex => ex is IOException && ex.Message.Contains("No se puede escribir"), "existing target write IO failure fails with clear message");

            string isolatedUpdatesRoot = Path.Combine(fixture, "isolated-updates");
            Directory.CreateDirectory(isolatedUpdatesRoot);
            string orphanStage = Path.Combine(isolatedUpdatesRoot, Guid.NewGuid().ToString("N"));
            string lockedOrphan = Path.Combine(isolatedUpdatesRoot, Guid.NewGuid().ToString("N"));
            string activeStage = Path.Combine(isolatedUpdatesRoot, Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(orphanStage);
            Directory.CreateDirectory(lockedOrphan);
            Directory.CreateDirectory(activeStage);
            File.WriteAllText(Path.Combine(orphanStage, "update.json"), "old");
            File.WriteAllText(Path.Combine(lockedOrphan, "update.json"), "locked");
            File.WriteAllText(Path.Combine(lockedOrphan, "Blackwall.exe"), "payload");
            File.WriteAllText(Path.Combine(activeStage, "update.json"), "active");
            DateTime oldTime = DateTime.UtcNow.AddDays(-2);
            Directory.SetLastWriteTimeUtc(orphanStage, oldTime);
            Directory.SetLastWriteTimeUtc(lockedOrphan, oldTime);
            Directory.SetLastWriteTimeUtc(activeStage, oldTime);
            try
            {
                using (var stageLock = OtaInstaller.AcquireStageLock(lockedOrphan, isolatedUpdatesRoot))
                {
                    OtaInstaller.CleanOrphanStages(activeStage, TimeSpan.FromHours(24), isolatedUpdatesRoot);
                }
                Check(!Directory.Exists(orphanStage), "old unlocked orphan stage in isolated Updates root is cleaned automatically");
                Check(Directory.Exists(activeStage) && File.Exists(Path.Combine(activeStage, "update.json")), "current stage is never removed by orphan cleanup");
                Check(Directory.Exists(lockedOrphan) && File.Exists(Path.Combine(lockedOrphan, "update.json")) && File.Exists(Path.Combine(lockedOrphan, "Blackwall.exe")), "locked stage is skipped completely via stage.lock without partial deletion");
                Check(!File.Exists(Path.Combine(lockedOrphan, OtaInstaller.StageLockFileName)), "stage.lock is automatically deleted when released");
            }
            finally
            {
                try { if (Directory.Exists(orphanStage)) OtaInstaller.CleanStage(orphanStage, isolatedUpdatesRoot); } catch { }
                try { if (Directory.Exists(lockedOrphan)) OtaInstaller.CleanStage(lockedOrphan, isolatedUpdatesRoot); } catch { }
                try { if (Directory.Exists(activeStage)) OtaInstaller.CleanStage(activeStage, isolatedUpdatesRoot); } catch { }
            }
            using (var rsa = new RSACryptoServiceProvider(3072))
            {
                rsa.PersistKeyInCsp = false;
                var data = Payload(payload, release.Version);
                byte[] signed = Sign(rsa, data);
                Reject(() => OtaProtocol.Verify(signed, OtaProtocol.PublicKey()), "Untrusted signing key is rejected");
                var own = OtaProtocol.Verify(signed, rsa.ToXmlString(false)); Check(own.Hash == release.Hash, "Signed contract is accepted with its pinned key");
                var binary = (Dictionary<string, object>)data["binary"];
                binary["sha256"] = ""; Reject(() => OtaProtocol.Verify(Sign(rsa, data), rsa.ToXmlString(false)), "Hash cannot be omitted"); binary["sha256"] = release.Hash;
                data["appVersion"] = "1.3"; Reject(() => OtaProtocol.Verify(Sign(rsa, data), rsa.ToXmlString(false)), "Signed malformed version is still rejected"); data["appVersion"] = release.Version;
                data["unknown"] = true; Reject(() => OtaProtocol.Verify(Sign(rsa, data), rsa.ToXmlString(false)), "Unknown schema fields rejected"); data.Remove("unknown");
                string tampered = Path.Combine(fixture, "tampered.exe"); File.Copy(payload, tampered); using (var file = File.Open(tampered, FileMode.Open, FileAccess.ReadWrite)) { file.Position = 500; int value = file.ReadByte(); file.Position = 500; file.WriteByte((byte)(value ^ 255)); }
                Reject(() => OtaProtocol.VerifyBinary(tampered, release), "Corrupt executable is rejected");
                string hostFixture = Path.Combine(fixture, "hosts"); Directory.CreateDirectory(hostFixture);
                File.WriteAllText(Path.Combine(hostFixture, "test-public.xml"), rsa.ToXmlString(false)); File.WriteAllBytes(Path.Combine(hostFixture, "padding.bin"), new byte[65536]); File.Copy(Path.Combine(project, "native-wpf", "OtaUpdate.cs"), Path.Combine(hostFixture, "OtaUpdate.cs"));
                CompileHost(hostFixture, Path.Combine(hostFixture, "old"), "1.3.0", false);
                // An older disposable host stands in for the installation, so the check never depends on the project's own Blackwall.exe version.
                string target = Path.Combine(fixture, "target.exe"); File.Copy(Path.Combine(hostFixture, "old", "Host.exe"), target); string original = OtaProtocol.HashFile(target);
                Reject(() => OtaInstaller.Apply(payload, target, release, candidate => false), "Failed health check triggers rollback");
                Check(OtaProtocol.HashFile(target) == original, "Rollback preserves the exact previous executable");
                string unsafeTarget = Path.Combine(fixture, "bad-backup.exe");
                File.Copy(target, unsafeTarget);
                RejectWith(() => OtaInstaller.Apply(payload, unsafeTarget, release, candidate =>
                {
                    File.WriteAllText(Directory.GetFiles(fixture, "bad-backup.exe.previous.*").Single(), "changed");
                    return false;
                }), ex => ex is InvalidDataException && ex.Message.Contains("respaldo"), "Immediate rollback rejects a modified backup");
                Check(OtaProtocol.HashFile(unsafeTarget) == release.Hash, "Modified backup never replaces the verified installation");
                using (var locked = File.Open(target + ".ota.lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None)) Reject(() => OtaInstaller.Apply(payload, target, release, candidate => true), "Concurrent installation is rejected");
                Check(OtaProtocol.HashFile(target) == original, "Concurrency failure never changes the target");
                using (var locked = File.Open(target, FileMode.Open, FileAccess.Read, FileShare.Read)) Reject(() => OtaInstaller.Apply(payload, target, release, candidate => true), "Locked installation is not overwritten");
                Check(OtaProtocol.HashFile(target) == original, "Locked-target failure preserves the original bytes");
                string staleBackup = target + ".previous." + Guid.NewGuid().ToString("N"), unrelated = target + ".previous.notas.txt", otherApp = Path.Combine(fixture, "other.exe.previous." + Guid.NewGuid().ToString("N"));
                foreach (string file in new[] { staleBackup, unrelated, otherApp }) File.WriteAllText(file, "keep?");
                Check(Directory.GetFiles(fixture, "target.exe.failed.*").Length == 1, "Fixture holds the rollback leftover before a successful update");
                string pending = target + ".pending." + Guid.NewGuid().ToString("N"), recovery = target + ".recovery." + Guid.NewGuid().ToString("N");
                File.WriteAllText(pending, "stale"); File.WriteAllText(recovery, "stale");
                OtaInstaller.Apply(payload, target, release, candidate => true); Check(OtaProtocol.HashFile(target) == release.Hash, "Successful transaction installs the verified bytes");
                Reject(() => OtaInstaller.Apply(payload, target, release, candidate => true), "Same-version reinstallation is rejected");
                Check(Directory.GetFiles(fixture, "target.exe.previous.*").Count(f => Regex.IsMatch(f, @"\.previous\.[a-f0-9]{32}$")) == 1 && !File.Exists(staleBackup), "Successful transaction keeps only the newest previous backup");
                Check(Directory.GetFiles(fixture, "target.exe.failed.*").Length == 0, "Successful transaction removes rollback leftovers");
                Check(!File.Exists(pending) && !File.Exists(recovery), "Successful update removes stale pending and recovery copies");
                Check(File.Exists(unrelated) && File.Exists(otherApp), "Cleanup never touches files that are not this executable's backups");
                string kept = Directory.GetFiles(fixture, "target.exe.previous.*").First(f => Regex.IsMatch(f, @"\.previous\.[a-f0-9]{32}$"));
                Check((File.GetAttributes(kept) & FileAttributes.Hidden) != 0 && (File.GetAttributes(target + ".ota-state.json") & FileAttributes.Hidden) != 0, "Backup and update state are hidden next to the executable");
                Check((File.GetAttributes(target) & FileAttributes.Hidden) == 0, "The executable itself stays visible");
                Check(!File.Exists(target + ".ota.lock"), "The install lock disappears once the update finishes");
                CompileHost(hostFixture, Path.Combine(hostFixture, "good"), "1.3.1", false);
                CompileHost(hostFixture, Path.Combine(hostFixture, "bad"), "1.3.1", true);
                ConcurrentWorkers(hostFixture, Path.Combine(hostFixture, "good", "Host.exe"), rsa);
                ProcessUpdate(hostFixture, Path.Combine(hostFixture, "good", "Host.exe"), rsa, true);
                ProcessUpdate(hostFixture, Path.Combine(hostFixture, "bad", "Host.exe"), rsa, false);
                PreparedProcessUpdate(hostFixture, Path.Combine(hostFixture, "good", "Host.exe"), rsa, false, false);
                PreparedProcessUpdate(hostFixture, Path.Combine(hostFixture, "good", "Host.exe"), rsa, false, true);
                PreparedProcessUpdate(hostFixture, Path.Combine(hostFixture, "good", "Host.exe"), rsa, true, false);
                RejectedProcessUpdate(hostFixture, Path.Combine(hostFixture, "old", "Host.exe"), rsa, "1.3.0", false);
                RejectedProcessUpdate(hostFixture, Path.Combine(hostFixture, "good", "Host.exe"), rsa, "1.3.1", true);
            }
            Console.WriteLine("PASS: " + checks + " OTA protocol, transaction and real subprocess checks (disposable copies only)."); return 0;
        }
        catch (Exception ex) { Console.Error.WriteLine("FAIL: " + ex); return 1; }
        finally
        {
            OtaInstaller.TestRoot = null;
            if (updates != null && Directory.Exists(updates)) Directory.Delete(updates, true);
        }
    }
}
