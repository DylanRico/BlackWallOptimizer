using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace Blackwall
{
    public sealed class OtaRelease
    {
        public string Version, Url, Hash, Notes;
        public long Size;
    }

    public static class OtaProtocol
    {
        public static JavaScriptSerializer Json { get { return new JavaScriptSerializer { MaxJsonLength = 262144, RecursionLimit = 12 }; } }
        public static Version ParseVersion(string value)
        {
            Version version;
            if (value == null || !Regex.IsMatch(value, @"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$") || !Version.TryParse(value, out version) || version.Major > 65534 || version.Minor > 65534 || version.Build > 65534)
                throw new InvalidDataException("Versión no válida; se requiere mayor.menor.parche.");
            return version;
        }
        public static Uri Https(string value)
        {
            Uri uri;
            if (!Uri.TryCreate(value, UriKind.Absolute, out uri) || uri.Scheme != "https" || !string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment))
                throw new InvalidDataException("Las actualizaciones requieren una URL HTTPS sin credenciales ni fragmento.");
            return uri;
        }
        public static string HashFile(string file)
        {
            using (var stream = File.OpenRead(file)) using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "").ToLowerInvariant();
        }
        public static string PublicKey()
        {
            using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("update-public-key.xml"))
            {
                if (stream == null) throw new InvalidDataException("Esta compilación no incorpora una clave OTA de confianza.");
                using (var reader = new StreamReader(stream)) return reader.ReadToEnd();
            }
        }
        private static void Keys(Dictionary<string, object> value, params string[] names)
        {
            if (value == null || value.Count != names.Length) throw new InvalidDataException("Estructura de manifiesto no válida.");
            foreach (string name in names) if (!value.ContainsKey(name)) throw new InvalidDataException("Falta el campo " + name);
        }
        public static OtaRelease Verify(byte[] envelope, string publicKey)
        {
            if (envelope.Length > 262144) throw new InvalidDataException("Manifiesto demasiado grande.");
            var outer = Json.Deserialize<Dictionary<string, object>>(new UTF8Encoding(false, true).GetString(envelope));
            Keys(outer, "payload", "signature");
            byte[] payload = Convert.FromBase64String((string)outer["payload"]);
            byte[] signature = Convert.FromBase64String((string)outer["signature"]);
            if (payload.Length > 65536) throw new InvalidDataException("Contenido del manifiesto demasiado grande.");
            using (var rsa = new RSACryptoServiceProvider())
            {
                rsa.PersistKeyInCsp = false;
                rsa.FromXmlString(publicKey);
                if (rsa.KeySize < 3072 || !rsa.PublicOnly || !rsa.VerifyData(payload, "SHA256", signature)) throw new InvalidDataException("Firma OTA no válida.");
            }
            var data = Json.Deserialize<Dictionary<string, object>>(new UTF8Encoding(false, true).GetString(payload));
            if (data != null && data.ContainsKey("expires"))
            {
                Keys(data, "schemaVersion", "appVersion", "binary", "changelog", "expires");
                DateTime expires;
                string expiration = data["expires"] as string;
                if (!DateTime.TryParseExact(expiration, new[] { "yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'" }, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out expires))
                    throw new InvalidDataException("La fecha de caducidad OTA no es válida; se requiere una fecha UTC ISO-8601.");
                if (expires <= DateTime.UtcNow) throw new InvalidDataException("El manifiesto de actualización ha caducado.");
            }
            else Keys(data, "schemaVersion", "appVersion", "binary", "changelog");
            if (!(data["schemaVersion"] is int) || (int)data["schemaVersion"] != 1) throw new InvalidDataException("Formato OTA no compatible.");
            string version = (string)data["appVersion"];
            ParseVersion(version);
            var binary = data["binary"] as Dictionary<string, object>;
            Keys(binary, "url", "sha256", "size");
            string hash = (string)binary["sha256"];
            if (!Regex.IsMatch(hash, "^[a-f0-9]{64}$")) throw new InvalidDataException("SHA-256 obligatorio no válido.");
            if (!(binary["size"] is int) && !(binary["size"] is long)) throw new InvalidDataException("Tamaño no válido.");
            long size = Convert.ToInt64(binary["size"], CultureInfo.InvariantCulture);
            if (size < 40960 || size > 104857600) throw new InvalidDataException("Tamaño de ejecutable no permitido.");
            string url = Https((string)binary["url"]).AbsoluteUri;
            var notes = data["changelog"] as System.Collections.IList;
            if (notes == null || notes.Count > 30) throw new InvalidDataException("Notas de versión no válidas.");
            var lines = new List<string>();
            foreach (object note in notes)
            {
                if (!(note is string) || ((string)note).Length > 1000) throw new InvalidDataException("Nota de versión no válida.");
                lines.Add((string)note);
            }
            return new OtaRelease { Version = version, Url = url, Hash = hash, Size = size, Notes = string.Join("\n", lines) };
        }
        public static void VerifyBinary(string path, OtaRelease release)
        {
            if (new FileInfo(path).Length != release.Size || HashFile(path) != release.Hash) throw new InvalidDataException("El tamaño o SHA-256 del ejecutable no coincide con el paquete firmado.");
            if (AssemblyName.GetAssemblyName(path).Version.ToString(3) != release.Version) throw new InvalidDataException("El ejecutable no corresponde a la versión firmada.");
        }
        public static bool Elevated()
        {
            return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    public static class OtaDownload
    {
        // Redirects are followed explicitly so HTTPS cannot silently downgrade to HTTP.
        public static Task Fetch(string url, string output, long maximum, long expected, Action<long, long> progress, CancellationToken cancel, int deadlineMs = 120000)
        {
            return Task.Run(() =>
            {
                using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancel))
                {
                deadline.CancelAfter(deadlineMs);
                Uri uri = OtaProtocol.Https(url);
                for (int redirect = 0; redirect <= 5; redirect++)
                {
                    var request = (HttpWebRequest)WebRequest.Create(uri);
                    request.AllowAutoRedirect = false;
                    request.Timeout = 15000; request.ReadWriteTimeout = 15000;
                    request.UserAgent = "Blackwall-OTA/2";
                    request.CachePolicy = new System.Net.Cache.RequestCachePolicy(System.Net.Cache.RequestCacheLevel.NoCacheNoStore);
                    using (deadline.Token.Register(request.Abort))
                    {
                    HttpWebResponse response;
                    try { response = (HttpWebResponse)request.GetResponse(); }
                    catch (WebException ex) { if (ex.Response != null) ex.Response.Dispose(); throw; }
                    using (response)
                    {
                        int status = (int)response.StatusCode;
                        if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308)
                        {
                            string location = response.Headers["Location"];
                            if (string.IsNullOrWhiteSpace(location)) throw new InvalidDataException("La redirección no incluye una ubicación.");
                            uri = OtaProtocol.Https(new Uri(uri, location).AbsoluteUri);
                            continue;
                        }
                        if (status != 200 || response.ContentLength > maximum || (expected > 0 && response.ContentLength >= 0 && response.ContentLength != expected)) throw new InvalidDataException("Respuesta de descarga no válida.");
                        using (var input = response.GetResponseStream())
                        using (var file = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                        {
                            byte[] buffer = new byte[65536]; long count = 0; int read;
                            while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                            {
                                deadline.Token.ThrowIfCancellationRequested(); count += read;
                                if (count > maximum || (expected > 0 && count > expected)) throw new InvalidDataException("Descarga mayor que el tamaño permitido.");
                                file.Write(buffer, 0, read);
                                if (progress != null) progress(count, expected > 0 ? expected : response.ContentLength);
                            }
                            if (expected > 0 && count != expected) throw new InvalidDataException("Descarga incompleta.");
                            file.Flush(true);
                        }
                        return;
                    }
                    }
                }
                throw new InvalidDataException("Demasiadas redirecciones.");
                }
            }, cancel);
        }
    }

    public static class OtaInstaller
    {
        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int processId);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr handle);
        public const string StageLockFileName = "stage.lock";
        internal static string TestRoot { get; set; }
        public static string Root { get { return TestRoot ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Blackwall", "Updates"); } }
        public static string NewStage()
        {
            string stage = Path.Combine(Root, Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(stage);
            CleanOrphanStages(stage);
            return stage;
        }
        public static string CheckStage(string stage)
        {
            return CheckStage(stage, null);
        }
        public static string CheckStage(string stage, string updatesRoot)
        {
            string expectedRoot = String.IsNullOrEmpty(updatesRoot) ? Root : Path.GetFullPath(updatesRoot);
            string full = Path.GetFullPath(stage);
            string parent = Path.GetDirectoryName(full);
            if (!String.Equals(parent, expectedRoot, StringComparison.OrdinalIgnoreCase) || !Regex.IsMatch(Path.GetFileName(full), "^[a-f0-9]{32}$"))
            {
                if (String.IsNullOrEmpty(updatesRoot) && !String.IsNullOrEmpty(parent) && parent.EndsWith(@"\Blackwall\Updates", StringComparison.OrdinalIgnoreCase) && !String.Equals(parent, Root, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("El directorio temporal de actualización pertenece a otra cuenta de usuario y no es accesible desde la sesión interactiva.");
                throw new InvalidDataException("Directorio de actualización no válido.");
            }
            RejectReparse(full);
            return full;
        }
        public static FileStream AcquireStageLock(string stage)
        {
            return AcquireStageLock(stage, null);
        }
        public static FileStream AcquireStageLock(string stage, string updatesRoot)
        {
            string full = CheckStage(stage, updatesRoot);
            string lockPath = Path.Combine(full, StageLockFileName);
            if (File.Exists(lockPath)) RejectReparse(lockPath);
            return OpenLock(lockPath);
        }
        public static FileStream TryAcquireStageLock(string stage, string updatesRoot = null)
        {
            try
            {
                return AcquireStageLock(stage, updatesRoot);
            }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
        }
        public static void EnsureSameInteractiveAccount(string sessionAccount, string currentAccount)
        {
            if (!String.IsNullOrEmpty(sessionAccount) && !String.Equals(sessionAccount, currentAccount, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Blackwall se ejecutó elevado con la cuenta " + currentAccount + ", distinta a la sesión interactiva (" + sessionAccount + "). El actualizador sin elevación no puede acceder a la carpeta temporal de otra cuenta. Cierra Blackwall y ábrelo desde la sesión de " + sessionAccount + ".");
        }
        public static void EnsureTargetWritable(string executablePath)
        {
            EnsureTargetWritable(executablePath, null);
        }
        internal static void EnsureTargetWritable(string executablePath, Action<string> probeWriter)
        {
            string target = Path.GetFullPath(executablePath);
            string folder = Path.GetDirectoryName(target);
            if (String.IsNullOrEmpty(folder) || !Directory.Exists(folder))
                throw new IOException("No se encontró la carpeta del ejecutable (" + (folder ?? target) + ").");
            RejectReparse(folder);
            string probe = Path.Combine(folder, ".blackwall-ota-write-test." + Guid.NewGuid().ToString("N"));
            try
            {
                if (probeWriter != null) probeWriter(probe);
                else using (new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose)) { }
            }
            catch (UnauthorizedAccessException)
            {
                throw new UnauthorizedAccessException("No hay permisos de escritura en la carpeta de Blackwall (" + folder + "). Mueve Blackwall.exe a una carpeta con permisos de escritura y vuelve a intentarlo.");
            }
            catch (IOException ex)
            {
                throw new IOException("No se puede escribir en la carpeta de Blackwall (" + folder + "): " + ex.Message, ex);
            }
        }
        public static void CleanOrphanStages(string currentStage = null)
        {
            CleanOrphanStages(currentStage, TimeSpan.FromHours(24), null);
        }
        public static void CleanOrphanStages(string currentStage, TimeSpan maxAge)
        {
            CleanOrphanStages(currentStage, maxAge, null);
        }
        // Best-effort cleanup of abandoned stage directories in Updates; acquires stage.lock first and skips locked stages completely.
        public static void CleanOrphanStages(string currentStage, TimeSpan maxAge, string updatesRoot)
        {
            try
            {
                string root = String.IsNullOrEmpty(updatesRoot) ? Root : Path.GetFullPath(updatesRoot);
                if (!Directory.Exists(root)) return;
                RejectReparse(root);
                string keep = String.IsNullOrEmpty(currentStage) ? null : Path.GetFullPath(currentStage);
                DateTime cutoff = DateTime.UtcNow - maxAge;
                foreach (string dir in Directory.GetDirectories(root))
                {
                    try
                    {
                        string full = Path.GetFullPath(dir);
                        if (keep != null && String.Equals(full, keep, StringComparison.OrdinalIgnoreCase)) continue;
                        if (!Regex.IsMatch(Path.GetFileName(full), "^[a-f0-9]{32}$")) continue;
                        if ((File.GetAttributes(full) & FileAttributes.ReparsePoint) != 0) continue;
                        if (Directory.GetLastWriteTimeUtc(full) > cutoff) continue;
                        using (var stageLock = TryAcquireStageLock(full, root))
                        {
                            if (stageLock == null) continue;
                            DeleteKnownStageFiles(full);
                        }
                        if ((File.GetAttributes(full) & FileAttributes.ReparsePoint) == 0 && Directory.GetFileSystemEntries(full).Length == 0)
                            Directory.Delete(full);
                    }
                    catch { }
                }
            }
            catch { }
        }
        public static string Quote(string value)
        {
            if (value.IndexOf('"') >= 0 || value.EndsWith("\\", StringComparison.Ordinal)) throw new InvalidDataException("Argumento no válido.");
            return "\"" + value + "\"";
        }
        public static async Task Start(string stage)
        {
            if (OtaProtocol.Elevated()) throw new InvalidOperationException("Para actualizar, cierra Blackwall y abre Blackwall.exe directamente sin Administrador.");
            CheckStage(stage);
            string current = Process.GetCurrentProcess().MainModule.FileName;
            EnsureTargetWritable(current);
            string worker = Path.Combine(stage, "worker.exe");
            File.Copy(current, worker, false);
            string token = Guid.NewGuid().ToString("N");
            var info = new ProcessStartInfo(worker, "--ota-install " + Quote(stage) + " " + Process.GetCurrentProcess().Id + " " + token) { UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden };
            using (var process = Process.Start(info))
            {
                for (int attempt = 0; attempt < 100; attempt++)
                {
                    if (TryReadSignal(Path.Combine(stage, "ready")) == token) return;
                    if (process.HasExited) throw new IOException("El instalador no pudo prepararse. Consulta " + Path.Combine(stage, "result.txt"));
                    await Task.Delay(100);
                }
            }
            throw new TimeoutException("El instalador no respondió; Blackwall permanece abierto.");
        }
        // This helper stays unelevated and can only replace its own executable through the existing installer.
        public static int RunPrepared(string[] args)
        {
            string stage = null;
            FileStream stageLock = null;
            try
            {
                if (args.Length != 6 || args[0] != "--ota-prepared" || !Regex.IsMatch(args[3], "^[a-f0-9]{64}$") || !Regex.IsMatch(args[5], "^[a-f0-9]{32}$")) return 2;
                stage = CheckStage(args[1]);
                if (OtaProtocol.Elevated())
                {
                    WriteSignal(Path.Combine(stage, "prepared-error"), "El asistente se inició como administrador. Abre Blackwall desde una sesión sin elevar y con UAC activo.");
                    return 2;
                }
                stageLock = AcquireStageLock(stage);
                EnsureTargetWritable(Process.GetCurrentProcess().MainModule.FileName);
                var release = OtaProtocol.Verify(File.ReadAllBytes(Path.Combine(stage, "update.json")), OtaProtocol.PublicKey());
                if (release.Version != args[2] || release.Hash != args[3] || OtaProtocol.ParseVersion(release.Version) <= OtaProtocol.ParseVersion(Assembly.GetExecutingAssembly().GetName().Version.ToString(3))) throw new InvalidDataException("La actualización preparada no coincide con la aceptada.");
                OtaProtocol.VerifyBinary(Path.Combine(stage, "Blackwall.exe"), release);
                IntPtr parent = OpenProcess(0x00100000, false, int.Parse(args[4], CultureInfo.InvariantCulture));
                if (parent == IntPtr.Zero) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "No se puede esperar el cierre de la ventana principal.");
                try
                {
                    if (WaitForSingleObject(parent, 0) != 258) throw new IOException("La ventana principal ya se cerró o no se puede esperar.");
                    WriteSignal(Path.Combine(stage, "prepared-ready"), args[5]);
                    if (WaitForSingleObject(parent, 30000) != 0) throw new TimeoutException("La ventana principal no se cerró; no se sustituyó el ejecutable.");
                    if (File.Exists(Path.Combine(stage, "cancelled"))) throw new OperationCanceledException("Actualización cancelada antes del reemplazo.");
                }
                finally { CloseHandle(parent); }
                // Release stage.lock before handing off to worker.exe so Run() can acquire it.
                stageLock.Dispose();
                stageLock = null;
                Start(stage).GetAwaiter().GetResult();
                return 0;
            }
            catch (OperationCanceledException)
            {
                if (stageLock != null) { try { stageLock.Dispose(); } catch { } stageLock = null; }
                if (stage != null) { try { CleanStage(stage); } catch { } }
                return 1;
            }
            catch (Exception ex)
            {
                if (stageLock != null) { try { stageLock.Dispose(); } catch { } stageLock = null; }
                if (stage != null) { try { WriteSignal(Path.Combine(stage, "prepared-error"), ex.Message); } catch { } }
                return 1;
            }
            finally
            {
                if (stageLock != null) { try { stageLock.Dispose(); } catch { } }
            }
        }

        private static void DeleteKnownStageFiles(string full)
        {
            RejectReparse(full);
            foreach (string name in new[] { "update.json", "Blackwall.exe", "worker.exe", "ready", "healthy", "result.txt", "cancelled", "prepared-ready", "prepared-error" })
            {
                string file = Path.Combine(full, name);
                if (!File.Exists(file)) continue;
                if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("El temporal contiene un enlace.");
                File.Delete(file);
            }
        }

        // Only known files in the current verified stage are removed; backups and unknown files stay intact.
        public static void CleanStage(string stage)
        {
            CleanStage(stage, null);
        }
        public static void CleanStage(string stage, string updatesRoot)
        {
            string full = CheckStage(stage, updatesRoot);
            using (var stageLock = AcquireStageLock(full, updatesRoot))
            {
                DeleteKnownStageFiles(full);
            }
            if ((File.GetAttributes(full) & FileAttributes.ReparsePoint) == 0 && Directory.GetFileSystemEntries(full).Length == 0)
                Directory.Delete(full);
        }
        // The parent identity supplies the only writable target; a plan cannot choose an arbitrary file.
        public static int Run(string[] args)
        {
            string stage = null;
            try
            {
                if (OtaProtocol.Elevated() || args.Length != 4 || !Regex.IsMatch(args[3], "^[a-f0-9]{32}$")) return 2;
                string requestedStage = CheckStage(args[1]);
                // Assign the result destination only after acquiring our own lock.
                var stageLock = AcquireStageLock(requestedStage);
                stage = requestedStage;
                string result;
                using (stageLock)
                using (var parent = Process.GetProcessById(int.Parse(args[2], CultureInfo.InvariantCulture)))
                {
                    string target = parent.MainModule.FileName;
                    EnsureTargetWritable(target);
                    using (var session = OpenLock(target + ".ota-session.lock"))
                    {
                    string previousHash = OtaProtocol.HashFile(target);
                    if (OtaProtocol.HashFile(target) != OtaProtocol.HashFile(Process.GetCurrentProcess().MainModule.FileName)) throw new InvalidDataException("El proceso padre no coincide con el instalador.");
                    var release = OtaProtocol.Verify(File.ReadAllBytes(Path.Combine(stage, "update.json")), OtaProtocol.PublicKey());
                    if (OtaProtocol.ParseVersion(release.Version) <= OtaProtocol.ParseVersion(Assembly.GetExecutingAssembly().GetName().Version.ToString(3))) throw new InvalidDataException("Se rechazó una actualización igual o anterior.");
                    string payload = Path.Combine(stage, "Blackwall.exe");
                    OtaProtocol.VerifyBinary(payload, release);
                    WriteSignal(Path.Combine(stage, "ready"), args[3]);
                    if (!parent.WaitForExit(30000)) throw new TimeoutException("Blackwall no se cerró; no se sustituyó el ejecutable.");
                    if (File.Exists(Path.Combine(stage, "cancelled"))) throw new OperationCanceledException("Instalación cancelada antes de reemplazar el ejecutable.");
                    if (OtaProtocol.HashFile(target) != previousHash) throw new IOException("El ejecutable cambió durante la preparación. Vuelve a comprobar la actualización.");
                    try { Apply(payload, target, release, candidate =>
                    {
                        var start = new ProcessStartInfo(candidate, "--ota-health " + Quote(stage) + " " + args[3]) { UseShellExecute = false };
                        using (var child = Process.Start(start))
                        {
                            for (int n = 0; n < 200; n++)
                            {
                                if (child.HasExited) return false;
                                if (TryReadSignal(Path.Combine(stage, "healthy")) == args[3])
                                {
                                    Thread.Sleep(2000); return !child.HasExited;
                                }
                                Thread.Sleep(100);
                            }
                            child.CloseMainWindow();
                            // Only the candidate process started here is stopped before rollback.
                            if (!child.WaitForExit(5000)) { child.Kill(); if (!child.WaitForExit(5000)) throw new IOException("No se pudo cerrar la nueva versión; se conserva el respaldo para recuperación manual."); }
                            return false;
                        }
                    }); }
                    catch
                    {
                        if (File.Exists(target) && OtaProtocol.HashFile(target) == previousHash) Process.Start(new ProcessStartInfo(target, "--ota-rollback " + Quote(stage)) { UseShellExecute = false });
                        throw;
                    }
                    result = "OK: versión " + release.Version + " iniciada; respaldo conservado.";
                    }
                }
                WriteSignal(Path.Combine(stage, "result.txt"), result);
                return 0;
            }
            catch (Exception ex)
            {
                if (stage != null) WriteSignal(Path.Combine(stage, "result.txt"), "ERROR: " + ex.Message);
                return 1;
            }
        }
        internal static void RejectReparse(string path)
        {
            string current = Path.GetFullPath(path);
            while (!String.IsNullOrEmpty(current))
            {
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Se rechazó un enlace en la ruta de instalación.");
                string parent = Path.GetDirectoryName(current);
                if (String.IsNullOrEmpty(parent) || parent == current) break;
                current = parent;
            }
        }
        private static void ReplaceWithRetry(string source, string destination, string backup, bool normalizeDestinationAttributes)
        {
            int[] delays = new[] { 40, 80, 120, 160, 240, 360, 540, 800 };
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    RejectReparse(destination);
                    if (normalizeDestinationAttributes && File.Exists(destination))
                        File.SetAttributes(destination, FileAttributes.Normal);
                    File.Replace(source, destination, backup);
                    return;
                }
                catch (IOException)
                {
                    if (attempt >= delays.Length) throw;
                }
                catch (UnauthorizedAccessException)
                {
                    if (attempt >= delays.Length) throw;
                }
                Thread.Sleep(delays[attempt]);
            }
        }
        private static void WriteSignal(string path, string content)
        {
            string temp = path + ".tmp." + Guid.NewGuid().ToString("N");
            try
            {
                byte[] bytes = Encoding.UTF8.GetBytes(content ?? "");
                using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    stream.Write(bytes, 0, bytes.Length);
                    stream.Flush(true);
                }
                if (File.Exists(path)) ReplaceWithRetry(temp, path, null, false);
                else File.Move(temp, path);
            }
            finally { if (File.Exists(temp)) File.Delete(temp); }
        }
        internal static string TryReadSignal(string path)
        {
            int[] delays = new[] { 25, 50, 75, 100 };
            for (int attempt = 0; ; attempt++)
            {
                if (!File.Exists(path)) return null;
                try
                {
                    using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    using (var reader = new StreamReader(stream, Encoding.UTF8))
                        return reader.ReadToEnd();
                }
                catch (FileNotFoundException) { return null; }
                catch (IOException)
                {
                    if (attempt >= delays.Length) throw;
                }
                Thread.Sleep(delays[attempt]);
            }
        }
        private static void WriteState(string journal, string state, string backup, string previousHash, string version)
        {
            string temp = journal + ".tmp." + Guid.NewGuid().ToString("N");
            bool wasHidden = File.Exists(journal) && (File.GetAttributes(journal) & FileAttributes.Hidden) != 0;
            try
            {
                byte[] bytes = Encoding.UTF8.GetBytes(OtaProtocol.Json.Serialize(new { state = state, backup = backup, previousHash = previousHash, version = version }));
                using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { stream.Write(bytes, 0, bytes.Length); stream.Flush(true); }
                if (File.Exists(journal)) { ReplaceWithRetry(temp, journal, null, true); if (wasHidden) Hide(journal); }
                else File.Move(temp, journal);
            }
            finally { if (File.Exists(temp)) File.Delete(temp); }
        }
        // Lock files delete themselves when released, so a finished update leaves none behind.
        private static FileStream OpenLock(string path)
        {
            return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose);
        }
        private static void Hide(string path)
        {
            if (File.Exists(path)) File.SetAttributes(path, File.GetAttributes(path) | FileAttributes.Hidden);
        }
        // Best effort, never fatal: keeps one backup, removes rollback leftovers and stale locks, hides the rest.
        // Only this executable's own GUID-named files are touched.
        private static void Tidy(string target, string keepBackup)
        {
            try { TidyCore(target, keepBackup); } catch { }
        }
        private static void TidyCore(string target, string keepBackup)
        {
            string folder = Path.GetDirectoryName(target), name = Path.GetFileName(target);
            string keep = keepBackup == null ? null : Path.GetFullPath(keepBackup);
            foreach (string kind in new[] { ".previous.", ".failed.", ".pending.", ".recovery." })
            {
                foreach (string file in Directory.GetFiles(folder, name + kind + "*"))
                {
                    try
                    {
                        if (!Regex.IsMatch(Path.GetFileName(file).Substring(name.Length + kind.Length), "^[a-fA-F0-9]{32}$")) continue;
                        if (kind == ".previous." && (keep == null || String.Equals(Path.GetFullPath(file), keep, StringComparison.OrdinalIgnoreCase))) continue;
                        if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0) continue;
                        File.SetAttributes(file, FileAttributes.Normal);
                        File.Delete(file);
                    }
                    catch { }
                }
            }
            foreach (string lockPath in new[] { target + ".ota.lock", target + ".ota-session.lock" })
            {
                try { if (File.Exists(lockPath) && (File.GetAttributes(lockPath) & FileAttributes.ReparsePoint) == 0) using (OpenLock(lockPath)) { } }
                catch { }
            }
            try { if (keep != null) Hide(keep); Hide(target + ".ota-state.json"); } catch { }
        }
        public static string RecoverInterrupted(string executable)
        {
            string target = Path.GetFullPath(executable), journal = target + ".ota-state.json";
            if (!File.Exists(journal)) return null;
            try
            {
                RejectReparse(target); RejectReparse(journal);
                if (new FileInfo(journal).Length > 16384) throw new InvalidDataException("Estado OTA demasiado grande.");
                var data = OtaProtocol.Json.Deserialize<Dictionary<string, object>>(File.ReadAllText(journal));
                if (data == null || !data.ContainsKey("state") || !(data["state"] is string)) throw new InvalidDataException("Estado OTA inválido.");
                string state = (string)data["state"];
                if (state == "healthy" || state == "rolled-back")
                {
                    // A finished update only needs its recorded backup; anything older is housekeeping.
                    string recorded = data.ContainsKey("backup") && data["backup"] is string ? (string)data["backup"] : null;
                    Tidy(target, state == "healthy" ? recorded : null);
                    return null;
                }
                if (state != "prepared" && state != "installed") throw new InvalidDataException("Fase OTA desconocida.");
                if (!data.ContainsKey("backup") || !(data["backup"] is string) || !data.ContainsKey("previousHash") || !(data["previousHash"] is string)) throw new InvalidDataException("Faltan datos verificables del respaldo.");
                string backup = (string)data["backup"], hash = (string)data["previousHash"];
                if (!Regex.IsMatch(hash, "^[a-fA-F0-9]{64}$") || !Path.IsPathRooted(backup) || !Path.GetFullPath(backup).StartsWith(target + ".previous.", StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Ruta o hash del respaldo inválido.");
                string suffix = Path.GetFullPath(backup).Substring((target + ".previous.").Length);
                if (!Regex.IsMatch(suffix, "^[a-fA-F0-9]{32}$")) throw new InvalidDataException("Nombre del respaldo inválido.");
                if (File.Exists(backup)) RejectReparse(backup);
                string lockPath = target + ".ota.lock";
                if (File.Exists(lockPath)) RejectReparse(lockPath);
                using (var installLock = OpenLock(lockPath))
                {
                    // Cut before the swap: the executable is still the previous version, so there is nothing to restore.
                    if (String.Equals(OtaProtocol.HashFile(target), hash, StringComparison.OrdinalIgnoreCase))
                    {
                        WriteState(journal, "rolled-back", backup, hash, data.ContainsKey("version") && data["version"] is string ? (string)data["version"] : "");
                        return null;
                    }
                    if (!String.Equals(OtaProtocol.HashFile(backup), hash, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("El hash del respaldo no coincide.");
                    string copy = target + ".recovery." + Guid.NewGuid().ToString("N");
                    try
                    {
                        File.Copy(backup, copy, false);
                        if (!String.Equals(OtaProtocol.HashFile(copy), hash, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("La copia del respaldo no coincide.");
                        ReplaceWithRetry(copy, target, target + ".failed." + Guid.NewGuid().ToString("N"), false);
                        WriteState(journal, "rolled-back", backup, hash, data.ContainsKey("version") && data["version"] is string ? (string)data["version"] : "");
                    }
                    finally { if (File.Exists(copy)) File.Delete(copy); }
                }
                return "Se recuperó la versión anterior tras una actualización interrumpida. Reinicia Blackwall para usarla.";
            }
            catch (Exception ex) { return "No se pudo completar la recuperación OTA. Revisa el ejecutable y el respaldo antes de continuar: " + ex.Message; }
        }
        public static void Apply(string payload, string target, OtaRelease release, Func<string, bool> healthy)
        {
            RejectReparse(target);
            using (var installLock = OpenLock(target + ".ota.lock"))
            {
            OtaProtocol.VerifyBinary(payload, release);
            if (OtaProtocol.ParseVersion(release.Version) <= OtaProtocol.ParseVersion(AssemblyName.GetAssemblyName(target).Version.ToString(3))) throw new InvalidDataException("No se permite instalar la misma versión ni una anterior.");
            string backup = target + ".previous." + Guid.NewGuid().ToString("N");
            string pending = target + ".pending." + Guid.NewGuid().ToString("N");
            File.Copy(payload, pending, false);
            bool replaced = false;
            string journal = target + ".ota-state.json";
            string previousHash = OtaProtocol.HashFile(target);
            Action<string> record = state => WriteState(journal, state, backup, previousHash, release.Version);
            try
            {
                OtaProtocol.VerifyBinary(pending, release);
                record("prepared");
                ReplaceWithRetry(pending, target, backup, false); replaced = true;
                record("installed");
                if (!healthy(target)) throw new IOException("La nueva versión no confirmó el arranque.");
                record("healthy");
                Tidy(target, backup);
            }
            catch
            {
                if (replaced)
                {
                    RejectReparse(backup);
                    if (OtaProtocol.HashFile(backup) != previousHash) throw new InvalidDataException("El respaldo cambió. No se pudo revertir la actualización de forma segura.");
                    ReplaceWithRetry(backup, target, target + ".failed." + Guid.NewGuid().ToString("N"), false);
                    record("rolled-back");
                }
                throw;
            }
            finally { if (File.Exists(pending)) File.Delete(pending); }
            }
        }
        public static void ReportHealthy(string[] args)
        {
            if (args.Length == 3 && args[0] == "--ota-health" && !OtaProtocol.Elevated() && Regex.IsMatch(args[2], "^[a-f0-9]{32}$"))
                WriteSignal(Path.Combine(CheckStage(args[1]), "healthy"), args[2]);
        }
    }
}
