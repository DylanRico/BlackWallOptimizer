using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using System.Windows.Media.Animation;
using System.Windows.Shell;
using Microsoft.Win32;

// Metadatos Oficiales PE Win32 (Evita falsos positivos heurísticos ML en antivirus)
[assembly: AssemblyTitle("Blackwall System & Hardware Suite")]
[assembly: AssemblyDescription("Hardware Audit, System Optimization and Package Manager Utility for Windows 10/11")]
[assembly: AssemblyConfiguration("Release")]
[assembly: AssemblyCompany("Blackwall Engineering")]
[assembly: AssemblyProduct("Blackwall Desktop Suite")]
[assembly: AssemblyCopyright("Copyright © 2026 Blackwall Engineering. All rights reserved.")]
[assembly: AssemblyTrademark("Blackwall")]
[assembly: ComVisible(false)]
[assembly: Guid("9f8b4e3a-6c21-4d58-9b7a-1e4c8d9f0a2b")]

namespace Blackwall
{
    // Windows' own Authenticode check (the one Explorer uses before running a download): signature intact and
    // chained to a trusted root. Unsigned or tampered files fail.
    internal static class Authenticode
    {
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
        private static extern uint WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid action, ref TrustData data);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct TrustFile { public uint cbStruct; public string pcwszFilePath; public IntPtr hFile; public IntPtr pgKnownSubject; }

        [StructLayout(LayoutKind.Sequential)]
        private struct TrustData
        {
            public uint cbStruct; public IntPtr pPolicyCallbackData; public IntPtr pSIPClientData; public uint dwUIChoice; public uint fdwRevocationChecks;
            public uint dwUnionChoice; public IntPtr pFile; public uint dwStateAction; public IntPtr hWVTStateData; public IntPtr pwszURLReference;
            public uint dwProvFlags; public uint dwUIContext; public IntPtr pSignatureSettings;
        }

        // The signing certificate's own name ("Google LLC"), or null when the file carries no embedded signature.
        public static string SignerName(string path)
        {
            try
            {
                using (var signed = System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(path))
                using (var cert = new System.Security.Cryptography.X509Certificates.X509Certificate2(signed))
                    return cert.GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.SimpleName, false);
            }
            catch (System.Security.Cryptography.CryptographicException) { return null; }
        }

        public static bool IsTrusted(string path)
        {
            var file = new TrustFile { cbStruct = (uint)Marshal.SizeOf(typeof(TrustFile)), pcwszFilePath = path };
            IntPtr filePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(TrustFile)));
            try
            {
                Marshal.StructureToPtr(file, filePtr, false);
                var data = new TrustData { cbStruct = (uint)Marshal.SizeOf(typeof(TrustData)), fdwRevocationChecks = 1 /* WTD_REVOKE_WHOLECHAIN */, dwUIChoice = 2 /* no UI */, dwUnionChoice = 1 /* file */, pFile = filePtr };
                return WinVerifyTrust(new IntPtr(-1), new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE") /* GENERIC_VERIFY_V2 */, ref data) == 0;
            }
            finally { Marshal.DestroyStructure(filePtr, typeof(TrustFile)); Marshal.FreeHGlobal(filePtr); }
        }
    }

    // Who is signed in to this Windows session (DOMAIN\user). When UAC asked for another administrator's password,
    // Blackwall runs as that account and its HKCU is not the person's own.
    internal static class SessionUser
    {
        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool WTSQuerySessionInformationW(IntPtr server, int sessionId, int infoClass, out IntPtr buffer, out int bytes);
        [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr memory);

        private static string Query(int infoClass)
        {
            IntPtr buffer; int bytes;
            if (!WTSQuerySessionInformationW(IntPtr.Zero, -1 /* this session */, infoClass, out buffer, out bytes)) return null;
            try { return Marshal.PtrToStringUni(buffer); }
            finally { WTSFreeMemory(buffer); }
        }

        public static string Name()
        {
            try
            {
                string user = Query(5 /* WTSUserName */), domain = Query(7 /* WTSDomainName */);
                return string.IsNullOrEmpty(user) ? null : (string.IsNullOrEmpty(domain) ? user : domain + "\\" + user);
            }
            catch (DllNotFoundException) { return null; }
            catch (EntryPointNotFoundException) { return null; }
        }
    }

    // srclient's own API: unlike the WMI method it returns the point's sequence number. srrestoreptapi.h packs
    // both structures to 1 byte: STATEMGRSTATUS is 12 bytes with the INT64 at offset 4 (natural packing read it
    // at offset 8 and always got 0).
    internal static class RestorePointApi
    {
        [StructLayout(LayoutKind.Sequential, Pack = 1, CharSet = CharSet.Unicode)]
        private struct RestorePointInfo { public uint EventType; public uint RestorePointType; public long SequenceNumber; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Description; }

        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        private struct StateManagerStatus { public uint Status; public long SequenceNumber; }

        [DllImport("srclient.dll", EntryPoint = "SRSetRestorePointW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SRSetRestorePointW(ref RestorePointInfo info, out StateManagerStatus status);

        // Returns 0 and the point's number, or the Win32 error Windows reported for BEGIN or END.
        public static int Create(string description, out long sequence)
        {
            var info = new RestorePointInfo { EventType = 100 /* BEGIN_SYSTEM_CHANGE */, RestorePointType = 12 /* MODIFY_SETTINGS */, Description = description };
            StateManagerStatus status;
            bool ok = SRSetRestorePointW(ref info, out status);
            sequence = status.SequenceNumber;
            if (!ok) return Failure(status);
            // Microsoft's sample: same structure, END event and the sequence BEGIN returned.
            info.EventType = 101; // END_SYSTEM_CHANGE
            info.SequenceNumber = sequence;
            return SRSetRestorePointW(ref info, out status) ? 0 : Failure(status);
        }

        private static int Failure(StateManagerStatus status)
        {
            int error = (int)status.Status;
            if (error == 0) error = Marshal.GetLastWin32Error();
            return error != 0 ? error : 1627; // ERROR_FUNCTION_FAILED: FALSE must never read as success
        }
    }

    // What Windows itself reports about the hardware, instead of guessing from names. Both layouts were checked
    // against this laptop (AMD Renoir: HwSchSupported=0; powercfg /a: S3 yes, S0 no, hibernation yes).
    internal static class HardwareCaps
    {
        [StructLayout(LayoutKind.Sequential)] private struct AdapterInfo { public uint hAdapter; public uint LuidLow; public int LuidHigh; public uint NumOfSources; public int bPrecisePresentRegionsPreferred; }
        [StructLayout(LayoutKind.Sequential)] private struct EnumAdapters2 { public uint NumAdapters; public IntPtr pAdapters; }
        [StructLayout(LayoutKind.Sequential)] private struct QueryAdapterInfo { public uint hAdapter; public uint Type; public IntPtr pPrivateDriverData; public uint PrivateDriverDataSize; }
        [StructLayout(LayoutKind.Sequential)] private struct CloseAdapter { public uint hAdapter; }
        [DllImport("gdi32.dll")] private static extern int D3DKMTEnumAdapters2(ref EnumAdapters2 adapters);
        [DllImport("gdi32.dll")] private static extern int D3DKMTQueryAdapterInfo(ref QueryAdapterInfo query);
        [DllImport("gdi32.dll")] private static extern int D3DKMTCloseAdapter(ref CloseAdapter close);
        [DllImport("powrprof.dll")] private static extern uint CallNtPowerInformation(int level, IntPtr input, uint inputLength, byte[] output, uint outputLength);

        // True when at least one GPU driver reports hardware-accelerated GPU scheduling (KMTQAITYPE_WDDM_2_7_CAPS,
        // bit 0 HwSchSupported). HwSchMode in the registry does nothing on any other GPU.
        public static bool? HagsSupported()
        {
            try
            {
                var adapters = new EnumAdapters2();
                if (D3DKMTEnumAdapters2(ref adapters) != 0) return null;
                int size = Marshal.SizeOf(typeof(AdapterInfo));
                adapters.pAdapters = Marshal.AllocHGlobal(size * (int)Math.Max(1, adapters.NumAdapters));
                IntPtr caps = Marshal.AllocHGlobal(4);
                try
                {
                    if (D3DKMTEnumAdapters2(ref adapters) != 0) return null;
                    bool supported = false;
                    for (int i = 0; i < adapters.NumAdapters; i++)
                    {
                        var info = (AdapterInfo)Marshal.PtrToStructure(adapters.pAdapters + i * size, typeof(AdapterInfo));
                        Marshal.WriteInt32(caps, 0);
                        var query = new QueryAdapterInfo { hAdapter = info.hAdapter, Type = 70 /* KMTQAITYPE_WDDM_2_7_CAPS */, pPrivateDriverData = caps, PrivateDriverDataSize = 4 };
                        if (D3DKMTQueryAdapterInfo(ref query) == 0 && (Marshal.ReadInt32(caps) & 1) != 0) supported = true;
                        var close = new CloseAdapter { hAdapter = info.hAdapter };
                        D3DKMTCloseAdapter(ref close);
                    }
                    return supported;
                }
                finally { Marshal.FreeHGlobal(caps); Marshal.FreeHGlobal(adapters.pAdapters); }
            }
            catch (EntryPointNotFoundException) { return null; } // pre-WDDM 2.x Windows
            catch (DllNotFoundException) { return null; }
        }

        // SYSTEM_POWER_CAPABILITIES (CallNtPowerInformation level 4): byte 2 LidPresent, 5 SystemS3, 6 SystemS4,
        // 8 HiberFilePresent, 20 AoAc (Modern Standby). Null when Windows does not answer.
        public static byte[] PowerCapabilities()
        {
            var buffer = new byte[76];
            try { return CallNtPowerInformation(4, IntPtr.Zero, 0, buffer, (uint)buffer.Length) == 0 ? buffer : null; }
            catch (DllNotFoundException) { return null; }
        }
    }

    public class Program
    {
        [STAThread]
        public static void Main(string[] args)
        {
            ConfigureTls();
            if (args.Length > 0 && args[0] == "--ota-install") { Environment.ExitCode = OtaInstaller.Run(args); return; }
            if (args.Length > 0 && args[0] == "--ota-prepared") { Environment.ExitCode = OtaInstaller.RunPrepared(args); return; }
            if (args.Length == 0 || args[0] != "--ota-health")
            {
                string recovery = OtaInstaller.RecoverInterrupted(Process.GetCurrentProcess().MainModule.FileName);
                if (recovery != null)
                {
                    MessageBox.Show(recovery, "Blackwall · actualización", MessageBoxButton.OK, MessageBoxImage.Warning);
                    if (recovery.StartsWith("Se recuperó", StringComparison.Ordinal)) return;
                }
                OtaInstaller.CleanOrphanStages();
            }
            if (!OtaProtocol.Elevated() && RequiresElevation(args))
            {
                try { Process.Start(new ProcessStartInfo(Process.GetCurrentProcess().MainModule.FileName, string.Join(" ", args.Select(OtaInstaller.Quote))) { UseShellExecute = true, Verb = "runas" }); }
                catch (System.ComponentModel.Win32Exception ex) { if (ex.NativeErrorCode != 1223) MessageBox.Show("No se pudo iniciar Blackwall con permisos: " + ex.Message, "Blackwall"); }
                return;
            }

            Application app = new Application();
            InstallCrashReporting(app);
            MainWindow win = new MainWindow();
            win.Loaded += (s, e) =>
            {
                if (args.Length == 2 && args[0] == "--ota-rollback")
                    try { win.ReportOtaRollback(OtaInstaller.CheckStage(args[1])); } catch { }
            };
            bool reported = false;
            win.ContentRendered += async (s, e) =>
            {
                if (reported) return;
                reported = true;
                try
                {
                    OtaInstaller.ReportHealthy(args);
                    if (args.Length == 3 && args[0] == "--ota-health" && !OtaProtocol.Elevated())
                    {
                        string result = Path.Combine(OtaInstaller.CheckStage(args[1]), "result.txt");
                        string signal = null;
                        for (int attempt = 0; attempt < 300 && (signal = OtaInstaller.TryReadSignal(result)) == null; attempt++) await Task.Delay(100);
                        if (win.IsVisible && signal != null && signal.StartsWith("OK:", StringComparison.Ordinal))
                        {
                            for (int attempt = 0; attempt < 10; attempt++)
                            {
                                bool retry = false;
                                try { OtaInstaller.CleanStage(args[1]); break; } catch (IOException) { retry = true; } catch (UnauthorizedAccessException) { retry = true; } catch { break; }
                                if (retry) await Task.Delay(200);
                            }
                            win.RelaunchAsAdministrator();
                        }
                    }
                }
                catch { }
            };
            app.Run(win);
        }

        // Any error nobody caught is shown and written to errores.log instead of closing the app or vanishing:
        // a failure must be visible ("falla en caliente"), never a silent success.
        internal static readonly string CrashLogPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Blackwall", "errores.log");
        private static DateTime _lastCrashDialog = DateTime.MinValue;

        internal static void InstallCrashReporting(Application app)
        {
            app.DispatcherUnhandledException += (s, e) => { e.Handled = true; ReportCrash(e.Exception, true); };
            AppDomain.CurrentDomain.UnhandledException += (s, e) => ReportCrash(e.ExceptionObject as Exception, true);
            TaskScheduler.UnobservedTaskException += (s, e) => { e.SetObserved(); ReportCrash(e.Exception, false); };
        }

        internal static void ReportCrash(Exception ex, bool showDialog)
        {
            if (ex == null) return;
            Exception root = ex is AggregateException && ex.InnerException != null ? ex.InnerException : ex;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(CrashLogPath));
                File.AppendAllText(CrashLogPath, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " · " + Assembly.GetExecutingAssembly().GetName().Version + Environment.NewLine + ex + Environment.NewLine + Environment.NewLine);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            var dispatcher = Application.Current != null ? Application.Current.Dispatcher : null;
            if (dispatcher == null) return;
            dispatcher.BeginInvoke(new Action(() =>
            {
                var window = Application.Current.MainWindow as MainWindow;
                if (window != null) window.ShowUnexpectedError(root.Message);
                // One dialog at a time: a failure repeating every frame must not bury the user in windows.
                if (!showDialog || (DateTime.UtcNow - _lastCrashDialog).TotalSeconds < 5) return;
                _lastCrashDialog = DateTime.UtcNow;
                MessageBox.Show("Blackwall encontró un error inesperado y no completó la última acción:\n\n" + root.Message + "\n\nNo se aplicó nada a medias sin avisar. Detalles guardados en:\n" + CrashLogPath, "Blackwall · error", MessageBoxButton.OK, MessageBoxImage.Error);
            }));
        }

        // Habilitar TLS 1.2 y TLS 1.3 (12288 = 0x3000) con fallback seguro a TLS 1.2 en Windows/.NET que no soporten TLS 1.3.
        internal static void ConfigureTls()
        {
            ConfigureTls(protocol => { ServicePointManager.SecurityProtocol = protocol; });
        }

        internal static SecurityProtocolType ConfigureTls(Action<SecurityProtocolType> setter)
        {
            SecurityProtocolType tls13And12 = SecurityProtocolType.Tls12 | (SecurityProtocolType)12288;
            try
            {
                setter(tls13And12);
                return tls13And12;
            }
            catch (NotSupportedException)
            {
                setter(SecurityProtocolType.Tls12);
                return SecurityProtocolType.Tls12;
            }
            catch (ArgumentException)
            {
                setter(SecurityProtocolType.Tls12);
                return SecurityProtocolType.Tls12;
            }
        }

        internal static bool RequiresElevation(string[] args)
        {
            return !(args.Length == 3 && args[0] == "--ota-health" && Regex.IsMatch(args[2], "^[a-f0-9]{32}$"));
        }

        internal static void LaunchUnelevated(string file, string arguments)
        {
            object windows = null, desktop = null, document = null, shell = null;
            try
            {
                windows = Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("9BA05972-F6A8-11CF-A442-00A0C90A8F39")));
                desktop = windows.GetType().InvokeMember("FindWindowSW", BindingFlags.InvokeMethod, null, windows, new object[] { 0, null, 8, 0, 1 });
                if (desktop == null) throw new InvalidOperationException("No se encontró el escritorio de Windows para abrir el actualizador sin elevación.");
                document = desktop.GetType().InvokeMember("Document", BindingFlags.GetProperty, null, desktop, null);
                shell = document.GetType().InvokeMember("Application", BindingFlags.GetProperty, null, document, null);
                shell.GetType().InvokeMember("ShellExecute", BindingFlags.InvokeMethod, null, shell, new object[] { file, arguments, Path.GetDirectoryName(file), "open", 1 });
            }
            finally
            {
                foreach (object item in new[] { shell, document, desktop, windows }) if (item != null && Marshal.IsComObject(item)) Marshal.ReleaseComObject(item);
            }
        }
    }

    public class SmoothScrollViewer : ScrollViewer
    {
        public SmoothScrollViewer() { Unloaded += (s, e) => StopSmoothScroll(); }
        private bool _reduceMotion;
        public bool ReduceMotion
        {
            get { return _reduceMotion; }
            set { _reduceMotion = value; if (value) StopSmoothScroll(); }
        }
        private double _targetOffset;
        private bool _scrolling;
        private readonly Stopwatch _lastOffsetChange = new Stopwatch();
        internal bool IsScrolling { get { return _scrolling || _directPending || (_lastOffsetChange.IsRunning && _lastOffsetChange.ElapsedMilliseconds < 140); } }
        internal event Action OffsetChanged;
        private bool _directPending;
        private readonly Stopwatch _scrollClock = new Stopwatch();
        private double _lastFrameMilliseconds;
        private double _renderOffset;
        private double _responseMilliseconds = 24.0;
        private TimeSpan _lastRenderingTime = TimeSpan.MinValue;

        protected override void OnMouseWheel(MouseWheelEventArgs e)
        {
            if (e.Handled) return;
            if (e.Delta == 0) { e.Handled = true; return; }
            if (ScrollableHeight <= 0 || Keyboard.Modifiers != ModifierKeys.None)
            {
                StopSmoothScroll();
                base.OnMouseWheel(e);
                return;
            }
            if (!_scrolling && !_directPending && ((VerticalOffset <= 0 && e.Delta > 0) || (VerticalOffset >= ScrollableHeight && e.Delta < 0))) return;
            double step = SystemParameters.WheelScrollLines < 0 ? ViewportHeight : SystemParameters.WheelScrollLines * 16.0;
            if (ReduceMotion || !SystemParameters.ClientAreaAnimation)
            {
                double directOrigin = _directPending ? _targetOffset : VerticalOffset;
                _targetOffset = Math.Max(0, Math.Min(ScrollableHeight, directOrigin - e.Delta / 120.0 * step));
                _directPending = true;
                ScrollToVerticalOffset(_targetOffset);
                e.Handled = true;
                return;
            }
            double from = VerticalOffset;
            _responseMilliseconds = Math.Abs(e.Delta) >= 120 ? 60.0 : 24.0;
            double origin = _scrolling && e.Delta * (_targetOffset - from) <= 0 ? _targetOffset : from;
            if (!_scrolling || origin == from) _renderOffset = from;
            _targetOffset = Math.Max(0, Math.Min(ScrollableHeight, origin - e.Delta / 120.0 * step));
            if (!_scrolling)
            {
                _scrolling = true;
                _lastFrameMilliseconds = 0;
                _lastRenderingTime = TimeSpan.MinValue;
                _scrollClock.Restart();
                CompositionTarget.Rendering += OnScrollFrame;
            }
            e.Handled = true;
        }

        private void OnScrollFrame(object sender, EventArgs e)
        {
            var frame = e as RenderingEventArgs;
            if (frame != null && frame.RenderingTime == _lastRenderingTime) return;
            if (frame != null) _lastRenderingTime = frame.RenderingTime;
            double now = _scrollClock.Elapsed.TotalMilliseconds;
            double elapsed = Math.Min(50, Math.Max(0, now - _lastFrameMilliseconds));
            _lastFrameMilliseconds = now;
            double remaining = _targetOffset - _renderOffset;
            if (Math.Abs(remaining) < 0.25)
            {
                ScrollToVerticalOffset(_targetOffset);
                StopSmoothScroll();
                return;
            }
            // One frame loop follows the accumulated input; event frequency never changes the scroll model.
            _renderOffset += remaining * (1 - Math.Exp(-elapsed / _responseMilliseconds));
            ScrollToVerticalOffset(_renderOffset);
        }

        internal void StopSmoothScroll()
        {
            _scrolling = false;
            _directPending = false;
            _scrollClock.Stop();
            CompositionTarget.Rendering -= OnScrollFrame;
        }

        protected override void OnPreviewMouseDown(MouseButtonEventArgs e)
        {
            StopSmoothScroll();
            base.OnPreviewMouseDown(e);
        }

        protected override void OnPreviewKeyDown(KeyEventArgs e)
        {
            StopSmoothScroll();
            base.OnPreviewKeyDown(e);
        }

        protected override void OnContentChanged(object oldContent, object newContent)
        {
            StopSmoothScroll();
            base.OnContentChanged(oldContent, newContent);
        }

        protected override void OnScrollChanged(ScrollChangedEventArgs e)
        {
            if (e.VerticalChange != 0 || e.HorizontalChange != 0)
            {
                bool started = !_lastOffsetChange.IsRunning || _lastOffsetChange.ElapsedMilliseconds >= 140;
                _lastOffsetChange.Restart();
                if (started && OffsetChanged != null) OffsetChanged();
            }
            if (_directPending && Math.Abs(VerticalOffset - _targetOffset) < 0.001) _directPending = false;
            base.OnScrollChanged(e);
        }
    }

    public class ActivityLogEntry
    {
        public DateTime Time;
        public string Level;   // info | success | warn | error
        public string Source;  // Optimización | Instalación | Sistema | Seguridad | Actualizaciones | Procesos
        public string Message;
    }

    // Display row for the virtualized log: data + theme brushes resolved when the row is shown.
    public class ActivityLogRow
    {
        public string Time { get; set; }
        public string Source { get; set; }
        public string Message { get; set; }
        public Brush Dot { get; set; }
        public Brush Text { get; set; }
        public Brush Muted { get; set; }
    }

    // One user-visible task (apply a tweak, install an app...). Mutated only on the UI thread.
    public class ActivityOperation
    {
        public string Title;
        public string Source;
        public string Step = "";
        public int Steps;      // 0 = unknown length (indeterminate progress)
        public int Done;
        public bool Finished;
        public bool Ok;
        public string Summary = "";
        public DateTime Started = DateTime.Now;
        public DateTime Ended;
    }

    // Applies a just-written preference to the running session (SystemParametersInfo, documented by Microsoft) or
    // broadcasts it like Windows Settings does, so it shows without signing out.
    public static class SettingsNotify
    {
        [StructLayout(LayoutKind.Sequential)] private struct FlagsOnly { public uint cbSize; public uint dwFlags; }
        [StructLayout(LayoutKind.Sequential)] private struct FilterKeys { public uint cbSize; public uint dwFlags; public uint iWaitMSec; public uint iDelayMSec; public uint iRepeatMSec; public uint iBounceMSec; }
        [DllImport("user32.dll", SetLastError = true)] private static extern bool SystemParametersInfo(uint action, uint param, int[] value, uint ini);
        [DllImport("user32.dll", SetLastError = true)] private static extern bool SystemParametersInfo(uint action, uint param, IntPtr value, uint ini);
        [DllImport("user32.dll", SetLastError = true)] private static extern bool SystemParametersInfo(uint action, uint param, ref FlagsOnly value, uint ini);
        [DllImport("user32.dll", SetLastError = true)] private static extern bool SystemParametersInfo(uint action, uint param, ref FilterKeys value, uint ini);
        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr SendMessageTimeout(IntPtr window, uint message, UIntPtr wParam, string lParam, uint flags, uint timeout, out UIntPtr result);
        private const uint UpdateAndSend = 0x1 | 0x2; // SPIF_UPDATEINIFILE | SPIF_SENDCHANGE

        private static void Check(bool ok, string what) { if (!ok) throw new InvalidOperationException(what + " (error " + Marshal.GetLastWin32Error() + ")"); }

        public static void Broadcast(string area)
        {
            UIntPtr result;
            SendMessageTimeout((IntPtr)0xFFFF, 0x001A, UIntPtr.Zero, area, 0x0002, 3000, out result); // WM_SETTINGCHANGE, SMTO_ABORTIFHUNG
        }

        public static void Mouse(int threshold1, int threshold2, int speed)
        {
            Check(SystemParametersInfo(0x0004, 0, new[] { threshold1, threshold2, speed }, UpdateAndSend), "SPI_SETMOUSE");
        }

        public static void WindowArranging(bool on)
        {
            Check(SystemParametersInfo(0x0083, 0, (IntPtr)(on ? 1 : 0), UpdateAndSend), "SPI_SETWINARRANGING");
        }

        // Sticky (0x3A/0x3B), Toggle (0x34/0x35) and Filter keys (0x32/0x33): read the live structure, change only the flags.
        public static void AccessibilityFlags(uint sticky, uint toggle, uint filter)
        {
            foreach (var pair in new[] { new[] { 0x3Au, 0x3Bu, sticky }, new[] { 0x34u, 0x35u, toggle } })
            {
                var data = new FlagsOnly { cbSize = (uint)Marshal.SizeOf(typeof(FlagsOnly)) };
                Check(SystemParametersInfo(pair[0], data.cbSize, ref data, 0), "SPI_GET 0x" + pair[0].ToString("X"));
                data.dwFlags = pair[2];
                Check(SystemParametersInfo(pair[1], data.cbSize, ref data, UpdateAndSend), "SPI_SET 0x" + pair[1].ToString("X"));
            }
            var keys = new FilterKeys { cbSize = (uint)Marshal.SizeOf(typeof(FilterKeys)) };
            Check(SystemParametersInfo(0x32, keys.cbSize, ref keys, 0), "SPI_GETFILTERKEYS");
            keys.dwFlags = filter;
            Check(SystemParametersInfo(0x33, keys.cbSize, ref keys, UpdateAndSend), "SPI_SETFILTERKEYS");
        }
    }

    public class MaterialCard : Border
    {
        private static readonly SolidColorBrush HighlightFill = CreateHighlightFill();
        private static readonly Pen HighlightEdge = CreateHighlightEdge();
        private static readonly Pen EmberEdge = CreateEmberEdge();
        private static SolidColorBrush CreateHighlightFill() { var brush = new SolidColorBrush(Color.FromArgb(9, 231, 237, 247)); brush.Freeze(); return brush; }
        private static Pen CreateHighlightEdge() { var pen = new Pen(new SolidColorBrush(Color.FromArgb(170, 231, 237, 247)), 1); pen.Freeze(); return pen; }
        private static Pen CreateEmberEdge() { var pen = new Pen(new SolidColorBrush(Color.FromArgb(145, 226, 70, 77)), 1); pen.Freeze(); return pen; }
        public Func<bool> Animate { get; set; }
        private static readonly DependencyProperty HighlightProperty = DependencyProperty.Register("Highlight", typeof(double), typeof(MaterialCard), new FrameworkPropertyMetadata(0.0, FrameworkPropertyMetadataOptions.AffectsRender));
        protected override void OnMouseEnter(MouseEventArgs e) { base.OnMouseEnter(e); Highlight(1); }
        protected override void OnMouseLeave(MouseEventArgs e) { base.OnMouseLeave(e); Highlight(0); }
        private void Highlight(double value)
        {
            double from = (double)GetValue(HighlightProperty);
            SetValue(HighlightProperty, value);
            BeginAnimation(HighlightProperty, Animate != null && Animate() ? new DoubleAnimation(from, value, TimeSpan.FromMilliseconds(160)) { FillBehavior = FillBehavior.Stop } : null);
        }
        public void StopMotion() { BeginAnimation(HighlightProperty, null); }
        protected override void OnRender(DrawingContext drawing)
        {
            base.OnRender(drawing);
            double highlight = (double)GetValue(HighlightProperty);
            if (highlight <= 0 || ActualWidth < 34 || ActualHeight < 34) return;
            drawing.PushOpacity(highlight);
            drawing.DrawRoundedRectangle(HighlightFill, null, new Rect(1, 1, ActualWidth - 2, ActualHeight - 2), 15, 15);
            drawing.DrawLine(HighlightEdge, new Point(17, 0.5), new Point(Math.Min(70, ActualWidth - 17), 0.5));
            drawing.DrawLine(EmberEdge, new Point(ActualWidth - 50, ActualHeight - 0.5), new Point(ActualWidth - 17, ActualHeight - 0.5));
            drawing.Pop();
        }
    }

    // Reflows existing cards without rebuilding them or losing selection and focus.
    public class AdaptiveCardGrid : Panel
    {
        // An expanded card grows alone: its row neighbours keep the row's normal height.
        public static readonly DependencyProperty ExpandedProperty = DependencyProperty.RegisterAttached(
            "Expanded", typeof(bool), typeof(AdaptiveCardGrid), new FrameworkPropertyMetadata(false, FrameworkPropertyMetadataOptions.AffectsParentMeasure));
        public static void SetExpanded(UIElement element, bool value) { element.SetValue(ExpandedProperty, value); }
        public static bool GetExpanded(UIElement element) { return (bool)element.GetValue(ExpandedProperty); }
        public int Columns { get; set; }
        private int _maxColumns = 4;
        public int MaxColumns { get { return _maxColumns; } set { _maxColumns = Math.Max(1, value); } }
        private double[] _rowHeights = new double[0];
        private double[] _baseHeights = new double[0];
        private readonly List<UIElement> _layoutChildren = new List<UIElement>();
        protected override Size MeasureOverride(Size available)
        {
            double width = double.IsInfinity(available.Width) ? 310 * Math.Max(1, Columns) : available.Width;
            _layoutChildren.Clear();
            foreach (UIElement child in Children) if (child.Visibility != Visibility.Collapsed) _layoutChildren.Add(child);
            Columns = Math.Max(1, Math.Min(Math.Max(1, _layoutChildren.Count), Math.Min(_maxColumns, (int)(width / 310))));
            int rows = (_layoutChildren.Count + Columns - 1) / Columns;
            if (_rowHeights.Length != rows) { _rowHeights = new double[rows]; _baseHeights = new double[rows]; }
            else { Array.Clear(_rowHeights, 0, rows); Array.Clear(_baseHeights, 0, rows); }
            for (int i = 0; i < _layoutChildren.Count; i++)
            {
                UIElement child = _layoutChildren[i];
                child.Measure(new Size(width / Columns, double.PositiveInfinity));
                _rowHeights[i / Columns] = Math.Max(_rowHeights[i / Columns], child.DesiredSize.Height);
                if (!GetExpanded(child)) _baseHeights[i / Columns] = Math.Max(_baseHeights[i / Columns], child.DesiredSize.Height);
            }
            return new Size(width, _rowHeights.Sum());
        }
        protected override Size ArrangeOverride(Size bounds)
        {
            double y = 0, width = bounds.Width / Math.Max(1, Columns);
            for (int i = 0; i < _layoutChildren.Count; i++)
            {
                UIElement child = _layoutChildren[i];
                int row = i / Columns;
                double height = GetExpanded(child) ? Math.Max(child.DesiredSize.Height, _baseHeights[row])
                    : _baseHeights[row] > 0 ? _baseHeights[row] : _rowHeights[row];
                child.Arrange(new Rect((i % Columns) * width, y, width, height));
                if (i % Columns == Columns - 1) y += _rowHeights[i / Columns];
            }
            return bounds;
        }
    }

    // One bounded GPU-accelerated plasma & starfield surface; never participates in hit testing.
    // Uses a single retained DrawingVisual with pre-frozen layered plasma Pens (batched via StreamGeometry)
    // and pre-rendered 64x64 frozen plasma-star GPU textures: zero per-frame WritePixels bus copies,
    // native infinite-resolution anti-aliasing at any DPI, and adaptive cadence for idle vs moving cursor.
    public class GraphiteNetwork : FrameworkElement
    {
        private const int Count = 90;
        private const int Buckets = 4;
        private const double LinkDistance = 165, PointerReach = 240, PointerPush = 150;
        private readonly Point[] _points = new Point[Count];
        private readonly Vector[] _velocities = new Vector[Count];
        private readonly Point[] _positions = new Point[Count];
        private readonly Stopwatch _clock = new Stopwatch();
        private readonly DrawingVisual _visual = new DrawingVisual();
        private double _previous;
        private readonly int _tier, _linkLimit, _targetFps;
        private int _fps, _vsyncSkip, _slowFrames, _fastFrames;
        private double _twinkleTime;
        private readonly int[] _cellNext = new int[Count];
        private readonly byte[] _links = new byte[Count];
        private int[] _cellHead;
        private static readonly double[] SinLut = new double[256], FadeLut = new double[256];
        private static readonly WriteableBitmap[] NightOrbs = new WriteableBitmap[3], DayOrbs = new WriteableBitmap[3];
        private static readonly Pen[] NightAura = new Pen[Buckets], NightMid = new Pen[Buckets], NightCore = new Pen[Buckets];
        private static readonly Pen[] DayAura = new Pen[Buckets], DayMid = new Pen[Buckets], DayCore = new Pen[Buckets];
        private static readonly double[] OrbRadii = new[] { 9.5, 16.0, 24.0 };

        static GraphiteNetwork()
        {
            for (int i = 0; i < 256; i++)
            {
                SinLut[i] = .74 + .26 * Math.Sin(i * Math.PI / 128);
                FadeLut[i] = Math.Pow(1 - Math.Sqrt(i / 255.0), .65);
            }
            for (int m = 0; m < 3; m++)
            {
                NightOrbs[m] = BuildPlasmaOrb(m, true);
                DayOrbs[m] = BuildPlasmaOrb(m, false);
            }
            for (int b = 0; b < Buckets; b++)
            {
                double t = (b + 1.0) / Buckets;
                NightAura[b] = MakeFrozenPen(Color.FromArgb((byte)(t * 54), 226, 44, 78), 10.5);
                NightMid[b] = MakeFrozenPen(Color.FromArgb((byte)(t * 165), 255, 98, 118), 3.4);
                NightCore[b] = MakeFrozenPen(Color.FromArgb((byte)(t * 244), 255, 248, 244), 1.15);

                DayAura[b] = MakeFrozenPen(Color.FromArgb((byte)(t * 42), 143, 24, 40), 8.0);
                DayMid[b] = MakeFrozenPen(Color.FromArgb((byte)(t * 115), 148, 44, 52), 2.6);
                DayCore[b] = MakeFrozenPen(Color.FromArgb((byte)(t * 188), 48, 34, 44), 1.0);
            }
        }

        private static Pen MakeFrozenPen(Color color, double thickness)
        {
            var brush = new SolidColorBrush(color);
            brush.Freeze();
            var pen = new Pen(brush, thickness) { StartLineCap = PenLineCap.Flat, EndLineCap = PenLineCap.Flat, LineJoin = PenLineJoin.Bevel };
            pen.Freeze();
            return pen;
        }

        private static WriteableBitmap BuildPlasmaOrb(int mag, bool dark)
        {
            const int size = 64;
            const double half = (size - 1) * 0.5;
            var pixels = new int[size * size];
            for (int y = 0; y < size; y++)
            {
                double dy = (y - half) / half;
                for (int x = 0; x < size; x++)
                {
                    double dx = (x - half) / half;
                    double r2 = dx * dx + dy * dy;
                    if (r2 > 1.0) continue;
                    double r = Math.Sqrt(r2);
                    double edge = 1.0 - r;
                    double edgeFade = edge * edge;
                    // Layered plasma energy sphere: incandescent core + electric plasma ring + smooth 4-point diffraction flares.
                    double core = Math.Exp(-r2 * (mag == 0 ? 44.0 : mag == 1 ? 28.0 : 20.0));
                    double plasma = (mag == 0 ? .36 : mag == 1 ? .52 : .64) * Math.Exp(-r2 * (mag == 0 ? 11.0 : 6.2)) * edgeFade;
                    double ax = Math.Abs(dx), ay = Math.Abs(dy);
                    double spikeH = Math.Exp(-ay * (mag == 2 ? 22.0 : 26.0)) * Math.Exp(-ax * (mag == 2 ? 3.2 : 4.6));
                    double spikeV = Math.Exp(-ax * (mag == 2 ? 22.0 : 26.0)) * Math.Exp(-ay * (mag == 2 ? 3.2 : 4.6));
                    double flare = (mag == 0 ? .24 : mag == 1 ? .56 : .78) * Math.Max(spikeH, spikeV) * edgeFade;
                    double diag = mag == 2 ? .24 * Math.Exp(-Math.Abs(ax - ay) * 20.0) * Math.Exp(-r * 5.2) * edgeFade : 0;

                    double alpha = Math.Min(1.0, core + plasma + flare + diag);
                    if (alpha < 0.004) continue;

                    double cr, cg, cb;
                    if (dark)
                    {
                        // White-hot core blending smoothly into rose-coral & electric crimson plasma aura.
                        double hot = Math.Min(1.0, core * 1.35 + flare * 0.65);
                        double warm = Math.Min(1.0, (1.0 - hot) * (mag == 0 ? 0.35 : 0.72));
                        double deep = Math.Max(0.0, 1.0 - hot - warm);
                        cr = hot * 255.0 + warm * 255.0 + deep * 226.0;
                        cg = hot * 252.0 + warm * 145.0 + deep * 54.0;
                        cb = hot * 255.0 + warm * 140.0 + deep * 88.0;
                    }
                    else
                    {
                        double hot = Math.Min(1.0, core * 1.15);
                        cr = hot * 36.0 + (1.0 - hot) * 143.0;
                        cg = hot * 48.0 + (1.0 - hot) * 32.0;
                        cb = hot * 62.0 + (1.0 - hot) * 48.0;
                    }
                    int a = Math.Min(255, Math.Max(0, (int)(alpha * 255.0)));
                    int pr = Math.Min(a, (int)(cr * a / 255.0));
                    int pg = Math.Min(a, (int)(cg * a / 255.0));
                    int pb = Math.Min(a, (int)(cb * a / 255.0));
                    pixels[y * size + x] = (a << 24) | (pr << 16) | (pg << 8) | pb;
                }
            }
            var bmp = new WriteableBitmap(size, size, 96, 96, PixelFormats.Pbgra32, null);
            bmp.WritePixels(new Int32Rect(0, 0, size, size), pixels, size * 4, 0);
            bmp.Freeze();
            return bmp;
        }

        private bool _running;
        internal Func<bool> IsScrollActive;
        private bool _dormant; // frame loop detached after IdleSeconds without the cursor; the last frame stays on screen
        private const double IdleSeconds = 8;
        private double _lastPointerMove = -1;
        private TimeSpan _lastRendering = TimeSpan.MinValue;
        private Point? _pointer;
        private Point _visualPointer;
        private double _pointerStrength;
        private bool _dark = true;
        private int _drawnLinks;
        public bool Running { get { return _running; } }
        public bool PointerActive { get { return _pointer.HasValue; } }
        public bool Dark { get { return _dark; } set { _dark = value; Redraw(); } }
        protected override int VisualChildrenCount { get { return 1; } }
        protected override Visual GetVisualChild(int index) { if (index != 0) throw new ArgumentOutOfRangeException("index"); return _visual; }

        public GraphiteNetwork() : this(RenderCapability.Tier >> 16) { }
        internal GraphiteNetwork(int tier)
        {
            _tier = tier;
            _targetFps = tier == 2 ? 60 : tier == 1 ? 20 : 0;
            _fps = _targetFps;
            _linkLimit = tier == 1 ? 3 : 4;
            IsHitTestVisible = false; ClipToBounds = true;
            RenderOptions.SetBitmapScalingMode(_visual, BitmapScalingMode.Linear);
            AddVisualChild(_visual);
            var random = new Random(7319);
            for (int i = 0; i < Count; i++)
            {
                _points[i] = new Point(random.NextDouble(), random.NextDouble());
                _velocities[i] = new Vector((random.NextDouble() - .5) * .04, (random.NextDouble() - .5) * .04);
            }
            Unloaded += (s, e) => SetRunning(false);
        }

        public void SetPointer(Point? point)
        {
            if (_tier == 0 || (!point.HasValue && !_pointer.HasValue && _pointerStrength == 0)) return;
            bool moved = !point.HasValue || !_pointer.HasValue || (_pointer.Value - point.Value).LengthSquared > 0.25;
            if (point.HasValue && !_pointer.HasValue && _pointerStrength < .01) _visualPointer = point.Value;
            _pointer = point;
            double now = _clock.Elapsed.TotalSeconds;
            if (moved) _lastPointerMove = now;
            if (_running && _dormant) { _dormant = false; _previous = now; if (!moved) _lastPointerMove = now - .7; CompositionTarget.Rendering += OnFrame; }
            if (!Running) { if (point.HasValue) _visualPointer = point.Value; _pointerStrength = point.HasValue ? 1 : 0; Redraw(); }
        }

        public void SetRunning(bool running)
        {
            if (_tier == 0) return;
            if (running && !_running)
            {
                _running = true; _dormant = false; _clock.Restart(); _previous = 0; _lastPointerMove = 0; _lastRendering = TimeSpan.MinValue;
                _vsyncSkip = 0; _slowFrames = 0; _fastFrames = 0; _fps = _targetFps;
                CompositionTarget.Rendering += OnFrame;
            }
            else if (!running && _running)
            {
                _running = false; _dormant = false; CompositionTarget.Rendering -= OnFrame; _clock.Stop();
                _pointer = null; _pointerStrength = 0; Redraw();
            }
        }

        // Runs on vsync: full native refresh while cursor is active, half cadence while idle, sleeps after IdleSeconds.
        private void OnFrame(object sender, EventArgs e)
        {
            if (!_running) return;
            var frame = e as RenderingEventArgs;
            if (frame != null) { if (frame.RenderingTime == _lastRendering) return; _lastRendering = frame.RenderingTime; }
            if (IsScrollActive != null && IsScrollActive()) return;
            double elapsed = _clock.Elapsed.TotalSeconds;
            bool interacting = elapsed - _lastPointerMove < .6 || Math.Abs((_pointer.HasValue ? 1 : 0) - _pointerStrength) > .02;
            if (!interacting && elapsed - _lastPointerMove > IdleSeconds) { CompositionTarget.Rendering -= OnFrame; _dormant = true; return; }
            // Full smooth vsync when interacting; exact every-2nd-vsync while idle (~25-30 FPS) for smooth drift at ~7% single-core CPU.
            int effectiveFps = interacting ? _fps : Math.Min(_fps, 30);
            int step = effectiveFps >= 60 ? 1 : effectiveFps >= 30 ? 2 : effectiveFps >= 20 ? 3 : 4;
            if (step > 1 && ++_vsyncSkip < step) return;
            _vsyncSkip = 0;

            double dt = Math.Min(.05, Math.Max(0, elapsed - _previous)); _previous = elapsed;
            _twinkleTime += dt;
            double blend = 1 - Math.Exp(-dt / .06);
            _pointerStrength += ((_pointer.HasValue ? 1 : 0) - _pointerStrength) * blend;
            if (_pointer.HasValue) _visualPointer += (_pointer.Value - _visualPointer) * blend;
            for (int i = 0; i < Count; i++)
            {
                var p = _points[i]; var v = _velocities[i]; p.X += v.X * dt; p.Y += v.Y * dt;
                if (p.X < 0 || p.X > 1) { v.X = -v.X; p.X = Math.Max(0, Math.Min(1, p.X)); }
                if (p.Y < 0 || p.Y > 1) { v.Y = -v.Y; p.Y = Math.Max(0, Math.Min(1, p.Y)); }
                _points[i] = p; _velocities[i] = v;
            }
            Redraw();
        }

        protected override void OnRenderSizeChanged(SizeChangedInfo sizeInfo) { base.OnRenderSizeChanged(sizeInfo); Redraw(); }

        private void Redraw()
        {
            double width = ActualWidth, height = ActualHeight;
            if (width <= 0 || height <= 0) return;
            long start = Stopwatch.GetTimestamp();
            int columns = (int)(width / LinkDistance) + 3, cells = columns * ((int)(height / LinkDistance) + 3);
            if (_cellHead == null || _cellHead.Length < cells) _cellHead = new int[cells];
            Array.Clear(_cellHead, 0, cells);
            Array.Clear(_links, 0, Count);

            bool pointer = _pointerStrength > .01;
            for (int i = 0; i < Count; i++)
            {
                Point p = new Point(_points[i].X * width, _points[i].Y * height);
                if (pointer)
                {
                    Vector away = p - _visualPointer;
                    double distance = away.LengthSquared / (PointerPush * PointerPush);
                    if (distance < 1) p += away * (.31 * _pointerStrength * (1 - distance));
                }
                _positions[i] = p;
            }

            // Batch all plasma arcs into 6 opacity buckets -> only <= 18 GPU DrawGeometry calls for the entire screen!
            var geometries = new StreamGeometry[Buckets];
            var contexts = new StreamGeometryContext[Buckets];
            int linkCount = 0;
            Action<Point, Point, double, int> addArc = (a, b, strength, seed) =>
            {
                int bucket = (int)(Math.Min(0.999, Math.Max(0, strength)) * Buckets);
                if (bucket < 0) return;
                if (geometries[bucket] == null)
                {
                    geometries[bucket] = new StreamGeometry();
                    contexts[bucket] = geometries[bucket].Open();
                }
                var ctx = contexts[bucket];
                // Lightweight 2-segment living plasma filament (zero expensive cubic/quadratic Bezier flattening on CPU).
                double mx = (a.X + b.X) * 0.5, my = (a.Y + b.Y) * 0.5;
                double dx = b.X - a.X, dy = b.Y - a.Y;
                double wave = Math.Sin(_twinkleTime * 1.6 + seed * 0.73) * (_running ? 0.042 : 0.016);
                Point bend = new Point(mx - dy * wave, my + dx * wave);
                ctx.BeginFigure(a, false, false);
                ctx.LineTo(bend, true, false);
                ctx.LineTo(b, true, false);
                linkCount++;
            };

            for (int i = 0; i < Count; i++)
            {
                Point a = _positions[i];
                if (a.X <= -LinkDistance || a.X >= width + LinkDistance || a.Y <= -LinkDistance || a.Y >= height + LinkDistance) continue;
                int cell = (1 + (int)(Math.Min(height, a.Y) / LinkDistance)) * columns + 1 + (int)(Math.Min(width, a.X) / LinkDistance);
                for (int row = cell - columns; row <= cell + columns && _links[i] < _linkLimit; row += columns)
                    for (int c = row - 1; c <= row + 1 && _links[i] < _linkLimit; c++)
                        for (int j = _cellHead[c] - 1; j >= 0 && _links[i] < _linkLimit; j = _cellNext[j] - 1)
                        {
                            if (_links[j] >= _linkLimit) continue;
                            Point b = _positions[j];
                            double d = (a - b).LengthSquared / (LinkDistance * LinkDistance);
                            if (d >= 1) continue;
                            _links[i]++; _links[j]++;
                            addArc(a, b, .78 * FadeLut[(int)(255 * d)], i * 31 + j);
                        }
                _cellNext[i] = _cellHead[cell];
                _cellHead[cell] = i + 1;
                if (pointer)
                {
                    double d = (a - _visualPointer).LengthSquared / (PointerReach * PointerReach);
                    if (d < 1) addArc(a, _visualPointer, .96 * FadeLut[(int)(255 * d)] * _pointerStrength, i * 67 + 11);
                }
            }
            _drawnLinks = linkCount;

            for (int b = 0; b < Buckets; b++)
            {
                if (contexts[b] != null)
                {
                    contexts[b].Close();
                    geometries[b].Freeze();
                }
            }

            Pen[] auraPens = _dark ? NightAura : DayAura;
            Pen[] midPens = _dark ? NightMid : DayMid;
            Pen[] corePens = _dark ? NightCore : DayCore;
            WriteableBitmap[] orbs = _dark ? NightOrbs : DayOrbs;

            using (var dc = _visual.RenderOpen())
            {
                // Pass 1: Layered GPU-anti-aliased plasma energy arcs (Aura -> Mid Sheath -> Hot Core).
                for (int b = 0; b < Buckets; b++)
                {
                    if (geometries[b] == null) continue;
                    if (_tier != 1) dc.DrawGeometry(null, auraPens[b], geometries[b]);
                    dc.DrawGeometry(null, midPens[b], geometries[b]);
                    dc.DrawGeometry(null, corePens[b], geometries[b]);
                }

                // Pass 2: Crisp 64x64 GPU-textured plasma star orbs with organic twinkle & comet micro-wake.
                for (int i = 0; i < Count; i++)
                {
                    Point p = _positions[i];
                    if (p.X < -30 || p.X > width + 30 || p.Y < -30 || p.Y > height + 30) continue;
                    int magnitude = i * 37 % 100;
                    int magIdx = magnitude < 50 ? 0 : magnitude < 84 ? 1 : 2;
                    int phase = (int)(_twinkleTime * (38 + i % 31) + i * 101) & 255;
                    double pulse = SinLut[phase];
                    double r = OrbRadii[magIdx] * (0.86 + 0.22 * pulse);
                    dc.DrawImage(orbs[magIdx], new Rect(p.X - r, p.Y - r, r * 2, r * 2));
                }
            }

            if (_running)
            {
                long ticks = Stopwatch.GetTimestamp() - start;
                if (ticks > Stopwatch.Frequency * .008)
                {
                    _fastFrames = 0;
                    if (++_slowFrames >= 4)
                    {
                        _slowFrames = 0;
                        _fps = _fps > 30 ? 30 : _fps > 20 ? 20 : 15;
                    }
                }
                else
                {
                    _slowFrames = 0;
                    if (_fps < _targetFps && ticks < Stopwatch.Frequency * .003 && ++_fastFrames >= 20)
                    {
                        _fastFrames = 0;
                        _fps = _targetFps;
                    }
                }
            }
        }
    }

    public class MainWindow : Window
    {
        // Paleta dinámica (Modo Cyberpunk Muro Negro / Modo Arasaka Claro)
        private bool _isDark = true;
        private SolidColorBrush BgApp;
        private SolidColorBrush BgSidebar;
        private SolidColorBrush BgSurface;
        private SolidColorBrush BgElevated;
        private SolidColorBrush BorderSubtle;
        private SolidColorBrush TextPrimary;
        private SolidColorBrush TextSecondary;
        private SolidColorBrush AccentBrush;
        private SolidColorBrush CyberCyanBrush;
        private SolidColorBrush RiskLowBg;
        private SolidColorBrush RiskLowText;
        private SolidColorBrush RiskMedBg;
        private SolidColorBrush RiskMedText;
        private SolidColorBrush RiskHighBg;
        private SolidColorBrush RiskHighText;

        // Estado de la aplicación
        private string _activeTab = "hardware";
        private string _lastRenderedTab;
        private bool _lastRenderedReady;
        private string _appCategoryScope = "Todas";
        private string _tweakSearchText = "";
        private string _appSearchText = "";
        private TextBox _sectionSearch;
        private Button _installSelectedButton;
        private Button _upgradeAllButton;
        private Button _cancelSoftwareButton;
        private Border _softwareBatchBar;
        private TextBlock _softwareBatchSummary;
        private Button _clearSoftwareSelectionButton;
        private volatile System.Threading.CancellationTokenSource _softwareCancel;
        private volatile bool _softwareInstallerRunning;
        private volatile Process _timedOutInstaller;
        private volatile Task _activeSoftwareDownloadTask;
        private volatile string _activeSoftwareDownloadFile;
        private readonly List<Button> _appInstallButtons = new List<Button>();
        private readonly Dictionary<string, CheckBox> _appCheckboxes = new Dictionary<string, CheckBox>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Border> _appCards = new Dictionary<string, Border>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, HashSet<string>> _selectedWorkloads = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _workloadDrawersOpen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // Every change Blackwall makes is journaled with the exact prior values, so it can be undone without a restore point.
        private string _changesPath;
        // The session's own account when Blackwall runs as a different one; null when they are the same or unknown.
        private string _sessionAccount;

        internal static bool IsOtherAccount(string sessionUser, string processUser)
        {
            return !string.IsNullOrEmpty(sessionUser) && !string.IsNullOrEmpty(processUser) && !string.Equals(sessionUser, processUser, StringComparison.OrdinalIgnoreCase);
        }

        internal static bool TouchesUserHive(Dictionary<string, object> tweak)
        {
            foreach (string key in new[] { "applyOps", "undoOps", "restoreOps" })
            {
                object ops;
                if (tweak.TryGetValue(key, out ops) && ops is IEnumerable &&
                    ((IEnumerable)ops).OfType<Dictionary<string, object>>().Any(IsUserOperation)) return true;
            }
            return false;
        }

        private static bool IsUserOperation(Dictionary<string, object> op)
        {
            string type = DictStr(op, "type");
            return DictStr(op, "hive").Equals("HKCU", StringComparison.OrdinalIgnoreCase)
                || type == "appx_install" || type == "appx_remove" || type == "appx_restore";
        }
        private List<Dictionary<string, object>> _changes = new List<Dictionary<string, object>>();
        private Dictionary<string, object> _restorePointRecord;
        private bool _restorePointDialogOpen;
        private DateTime _lastRestorePointWatch = DateTime.MinValue;

        private Dictionary<string, object> _hardware = null;
        private List<Dictionary<string, object>> _tweaks = new List<Dictionary<string, object>>();
        private Dictionary<string, bool> _tweakStates = new Dictionary<string, bool>();
        private bool _tweakReadInvalidated;
        private Dictionary<string, Action<bool>> _tweakCardUpdaters = new Dictionary<string, Action<bool>>();
        private List<Dictionary<string, object>> _apps = new List<Dictionary<string, object>>();
        private List<string> _appCategories = new List<string>();
        private Dictionary<string, Dictionary<string, object>> _installedApps = new Dictionary<string, Dictionary<string, object>>();
        private HashSet<string> _selectedApps = new HashSet<string>();
        private Dictionary<string, object> _versionInfo = null;
        private OtaRelease _availableRelease;
        private string _announcedRelease;
        private Window _otaDialog;
        private Border _otaNotice;
        private bool _otaInProgress;
        private List<Dictionary<string, object>> _liveScripts = new List<Dictionary<string, object>>();
        private bool _monitorProcessesChanged;
        private readonly Dictionary<int, TextBlock> _monitorProcessMemoryLabels = new Dictionary<int, TextBlock>();
        private StackPanel _monitorProcessPanel;
        private TextBlock _monitorProcessTitle;
        private List<Dictionary<string, object>> _restorePoints = new List<Dictionary<string, object>>();
        private const int ActivityLogLimit = 500;
        private const int ActivityRowLimit = 200;
        private readonly List<ActivityLogEntry> _activityLog = new List<ActivityLogEntry>();
        private readonly List<ActivityOperation> _operations = new List<ActivityOperation>();
        private int _operationsCompleted, _operationsFailed;
        private string _activityFilter = "all";
        private ItemsControl _activityLogRows;
        private ScrollViewer _activityLogScroll;
        private TextBlock _activityLogEmpty;
        private StackPanel _activityOpsPanel;
        private TextBlock _activitySummary;
        private ProgressBar _footerProgress;
        private bool _activityRefreshQueued;

        // Controles principales de UI
        private Border _rootBorder;
        private Grid _rootGrid;
        private GraphiteNetwork _network;
        private Border _logoBox;
        private TextBlock _deviceBadgeText;
        private TextBox _omniboxInput;
        private Popup _omniboxPopup;
        private StackPanel _omniboxResultsPanel;
        private readonly List<Button> _omniboxItems = new List<Button>();
        private int _omniboxSelected = -1;
        private string _pendingSearchId;
        private Button _themeBtn;
        private Button _otaBtn;
        private Button _minBtn;
        private Button _maxBtn;
        private Button _closeBtn;
        private ScrollViewer _mainScroll;
        private TextBlock _statusText;
        private TextBlock _taskText;
        private Dictionary<string, Button> _navButtons = new Dictionary<string, Button>();
        private DispatcherTimer _scriptMonitorTimer;
        private JavaScriptSerializer _json = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
        private readonly Dictionary<string, Task> _readTasks = new Dictionary<string, Task>();
        private readonly HashSet<string> _loadedModules = new HashSet<string>();
        private readonly Dictionary<string, string> _readErrors = new Dictionary<string, string>();
        private readonly Dictionary<string, string> _readLabels = new Dictionary<string, string>();
        private readonly Dictionary<string, int> _readProgress = new Dictionary<string, int>();
        private Border _activityPanel;
        private TextBlock _activityTitle;
        private TextBlock _activityDetail;
        private ProgressBar _activityProgress;
        private Button _activityRetry;
        private Button _activityDismiss;

        private readonly string _preferencesPath;
        private bool _sidebarCollapsed = true;
        private bool _reduceMotion;
        private readonly HashSet<string> _pendingTweaks = new HashSet<string>();
        private readonly HashSet<string> _uiActions = new HashSet<string>();
        private readonly Dictionary<string, string> _tweakActionErrors = new Dictionary<string, string>();
        private Func<Dictionary<string, object>, bool, Task> _executeTweakAction;
        private Func<string, List<Dictionary<string, object>>, Task<List<Dictionary<string, object>>>> _confirmApply;
        private Func<Dictionary<string, object>, bool> _confirmCatalogRevert;
        private Func<List<Dictionary<string, object>>, bool> _confirmLeftoverRevert;
        private Func<List<Dictionary<string, object>>, int, bool> _confirmFullReset;
        private Func<List<Dictionary<string, object>>, int, bool> _confirmBatchRevert;
        private Action<List<string>, List<KeyValuePair<string, string>>> _reportFullReset;
        private Func<string, string> _powercfg;
        private Func<string, string, string> _appxTool;
        private Func<bool> _confirmPowerRepair;
        private Func<string, string, bool> _confirmCleanup;
        private Func<Task<bool>> _ensureRestorePoint;
        private bool _repairPowerOnReset;
        private ColumnDefinition _sidebarColumn;
        private Border _sidebarBorder;
        private Border _sidebarScrim;
        private Button _sidebarToggle;
        private Button _motionToggle;
        private readonly List<FrameworkElement> _expandedSidebarElements = new List<FrameworkElement>();
        private readonly List<SmoothScrollViewer> _scrollViewers = new List<SmoothScrollViewer>();
        private readonly List<FrameworkElement> _motionEntrances = new List<FrameworkElement>();
        private readonly HashSet<FrameworkElement> _revealedCards = new HashSet<FrameworkElement>();
        private List<FrameworkElement> _pageMotionCards = new List<FrameworkElement>();
        private FrameworkElement _motionPage;
        private readonly HashSet<Button> _motionButtons = new HashSet<Button>();
        private RotateTransform _dashboardEdgeRotation;
        private readonly RotateTransform _scanEdgeRotation = new RotateTransform(0, 0.5, 0.5);
        private LinearGradientBrush _scanEdgeBrush;
        private static readonly DependencyProperty MotionWiredProperty = DependencyProperty.RegisterAttached("MotionWired", typeof(bool), typeof(MainWindow), new PropertyMetadata(false));
        private static readonly DependencyProperty SidebarWidthProperty = DependencyProperty.Register("SidebarWidth", typeof(double), typeof(MainWindow), new PropertyMetadata(248.0, (d, e) =>
        {
            var window = (MainWindow)d;
            if (window._sidebarBorder != null) window._sidebarBorder.Width = (double)e.NewValue;
        }));
        private bool MotionAllowed { get { return !_reduceMotion && SystemParameters.ClientAreaAnimation; } }

        public MainWindow() : this(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Blackwall", "ui-preferences.json")) { }

        public MainWindow(string preferencesPath)
        {
            _preferencesPath = preferencesPath;
            _executeTweakAction = ExecuteTweakAsync;
            _confirmApply = ConfirmApplyAsync;
            _confirmCatalogRevert = ConfirmCatalogRevert;
            _confirmLeftoverRevert = ConfirmLeftoverRevert;
            _confirmFullReset = ConfirmFullReset;
            _confirmBatchRevert = ConfirmBatchRevert;
            _reportFullReset = ReportFullReset;
            _powercfg = RunPowercfg;
            _appxTool = RunAppxTool;
            _confirmPowerRepair = ConfirmPowerRepair;
            _confirmCleanup = ConfirmCleanup;
            _ensureRestorePoint = EnsureRestorePointCoreAsync;
            _checkRestorePoint = CheckRecordedRestorePointAsync;
            _notifyPreference = NotifyPreference;
            _restartExplorer = RestartExplorerAsync;
            _confirmRestart = ConfirmRestart;
            _runShutdown = args => { int code; RunSystemToolDirect("shutdown.exe", args, out code, 15000); return code == 0; };
            _changesPath = Path.Combine(Path.GetDirectoryName(preferencesPath), "cambios.json");
            string session = SessionUser.Name();
            _sessionAccount = IsOtherAccount(session, WindowsIdentity.GetCurrent().Name) ? session : null;
            LoadUiPreferences();
            bool isAdmin = IsAdministrator();
            Title = "Blackwall — Muro Negro" + (isAdmin ? " [ADMINISTRADOR]" : " [Modo Estándar]");
            // Never ask for more than the work area: small laptops or 125–150 % scaling would clip the restored window.
            Rect workArea = SystemParameters.WorkArea;
            Width = Math.Min(1400, workArea.Width);
            Height = Math.Min(880, workArea.Height);
            MinWidth = Math.Min(1080, workArea.Width);
            MinHeight = Math.Min(700, workArea.Height);
            WindowStartupLocation = WindowStartupLocation.CenterScreen;

            // Configuración de Ventana Sin Bordes de Windows (Custom WindowChrome) y Maximizado Permanente
            WindowStyle = WindowStyle.None;
            ResizeMode = ResizeMode.CanResize;
            WindowState = WindowState.Maximized;

            WindowChrome chrome = new WindowChrome
            {
                CaptionHeight = 54,
                ResizeBorderThickness = new Thickness(6),
                GlassFrameThickness = new Thickness(0, 0, 0, 1),
                CornerRadius = new CornerRadius(0),
                UseAeroCaptionButtons = false
            };
            WindowChrome.SetWindowChrome(this, chrome);
            SourceInitialized += (s, e) => HwndSource.FromHwnd(new WindowInteropHelper(this).Handle).AddHook(WindowBoundsHook);

            this.StateChanged += (s, e) =>
            {
                if (this.WindowState == WindowState.Maximized)
                {
                    if (_rootBorder != null) _rootBorder.Padding = new Thickness(7);
                }
                else
                {
                    if (_rootBorder != null) _rootBorder.Padding = new Thickness(0);
                }
                UpdateMaximizeButton();
            };

            AppendLog("Blackwall iniciado · herramientas nativas de Windows disponibles.", "info", "Sistema");
            AppendLog(isAdmin ? "Ejecutándose como administrador." : "Ejecutándose sin permisos de administrador: algunos ajustes no se podrán aplicar.", isAdmin ? "info" : "warn", "Sistema");

            LoadEmbeddedCatalogs();
            LoadJournal(); // after the catalog: journal entries are validated against it
            UpdateThemeBrushes();
            BuildShellUI();
            InitializeActivityPanel();
            Activated += (s, e) =>
            {
                UpdateAmbientMotion(); AnnounceAvailableUpdate();
                if ((DateTime.UtcNow - _lastRestorePointWatch).TotalMinutes >= 2) { var watch = WatchRestorePointAsync(); }
            };
            Deactivated += (s, e) => { foreach (var viewer in _scrollViewers) viewer.StopSmoothScroll(); UpdateAmbientMotion(); };
            StateChanged += (s, e) => { if (WindowState == WindowState.Minimized) foreach (var viewer in _scrollViewers) viewer.StopSmoothScroll(); UpdateAmbientMotion(); };
            IsVisibleChanged += (s, e) => UpdateAmbientMotion();
            SystemParameters.StaticPropertyChanged += OnSystemMotionChanged;
            Closed += (s, e) =>
            {
                SystemParameters.StaticPropertyChanged -= OnSystemMotionChanged;
                _scriptMonitorTimer.Stop();
                if (_network != null) _network.SetRunning(false);
                SetDashboardEdgeMotion(false);
                SetCeitoMotion(false);
                _scanEdgeRotation.BeginAnimation(RotateTransform.AngleProperty, null);
                StopEntrances();
            };

            this.PreviewKeyDown += (s, e) =>
            {
                if ((Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control && e.Key == Key.K)
                {
                    e.Handled = true;
                    _omniboxInput.Focus();
                    _omniboxInput.SelectAll();
                }
                else if (e.Key == Key.Escape && _omniboxPopup != null)
                {
                    bool searchOpen = _omniboxPopup.IsOpen;
                    _omniboxPopup.IsOpen = false;
                    if (searchOpen) _omniboxInput.Focus();
                    else if (!_sidebarCollapsed) ToggleSidebar();
                    e.Handled = true;
                }
            };

            this.Loaded += async (s, e) =>
            {
                TriggerLogoGlitch();
                RenderCurrentTab();
                await Dispatcher.Yield(DispatcherPriority.Background);
                var updateCheck = CheckRemoteOtaAsync(true);
                var restoreWatch = WatchRestorePointAsync();
                await RefreshHardwareNativeAsync();
            };

            _scriptMonitorTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3) };
            _scriptMonitorTimer.Tick += async (s, e) =>
            {
                if (IsVisible && WindowState != WindowState.Minimized && _activeTab == "monitor" && !_readTasks.ContainsKey("monitor") && !_readErrors.ContainsKey("monitor"))
                {
                    await RefreshLiveScriptsNativeAsync(true);
                }
            };
            _scriptMonitorTimer.Start();
            this.Closing += (s, e) => CleanupSoftwareOnWindowClose();
        }

        private void LoadUiPreferences()
        {
            try
            {
                if (!File.Exists(_preferencesPath)) return;
                var settings = _json.Deserialize<Dictionary<string, object>>(File.ReadAllText(_preferencesPath));
                if (settings.ContainsKey("sidebarCollapsed")) _sidebarCollapsed = GetBool(settings, "sidebarCollapsed");
                _reduceMotion = GetBool(settings, "reduceMotion");
                if (settings.ContainsKey("dark")) _isDark = GetBool(settings, "dark");
            }
            catch { AppendLog("Preferencias no válidas; se usarán los valores iniciales.", "warn", "Sistema"); }
        }

        private static void ReplaceFileWithRetry(string source, string destination)
        {
            int[] delays = new[] { 40, 80, 120, 160, 200 };
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    if (File.Exists(destination)) File.Replace(source, destination, null);
                    else File.Move(source, destination);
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
                System.Threading.Thread.Sleep(delays[attempt]);
            }
        }

        private void SaveUiPreferences()
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_preferencesPath));
                string temp = _preferencesPath + ".tmp";
                File.WriteAllText(temp, _json.Serialize(new { sidebarCollapsed = _sidebarCollapsed, reduceMotion = _reduceMotion, dark = _isDark }));
                ReplaceFileWithRetry(temp, _preferencesPath);
            }
            catch (Exception ex) { AppendLog("No se pudo guardar la preferencia visual: " + ex.Message, "INTERFAZ"); }
        }

        internal void ShowUnexpectedError(string message)
        {
            AppendLog("Error inesperado: " + message, "ERROR");
            SetStatus("✕ Error inesperado: " + message, "Detalles en errores.log");
        }

        private void LoadJournal()
        {
            try
            {
                if (!File.Exists(_changesPath)) { _changes = new List<Dictionary<string, object>>(); SetRestorePointState(null, "none", null); return; }
                var journal = _json.Deserialize<Dictionary<string, object>>(File.ReadAllText(_changesPath));
                var record = journal.ContainsKey("restorePoint") ? journal["restorePoint"] as Dictionary<string, object> : null;
                if (record == null || _restorePointRecord == null || record.Count != _restorePointRecord.Count ||
                    record.Any(pair => !_restorePointRecord.ContainsKey(pair.Key) || !Equals(pair.Value, _restorePointRecord[pair.Key])))
                    SetRestorePointState(record, "none", null);
                var loaded = journal.ContainsKey("changes") ? ConvertToDictList(journal["changes"]) : new List<Dictionary<string, object>>();
                // Older versions could record a deletion for a service absent during capture.
                // Keep the other valid restore operations in a mixed entry.
                foreach (var change in loaded)
                {
                    object raw;
                    if (!change.TryGetValue("restoreOps", out raw) || !(raw is IEnumerable) || raw is string) continue;
                    var ops = ((IEnumerable)raw).Cast<object>().ToList();
                    int removed = ops.RemoveAll(item => item is Dictionary<string, object> && IsServiceStartDelete((Dictionary<string, object>)item));
                    if (removed > 0) change["restoreOps"] = ops.Count == 0 ? null : ops;
                }
                _changes = loaded.Where(IsAllowedChange).ToList();
                if (_changes.Count < loaded.Count)
                    AppendLog((loaded.Count - _changes.Count) + " entradas del registro de cambios se descartaron: piden cambios que el catálogo de Blackwall no hace (archivo dañado o manipulado).", "warn", "Seguridad");
            }
            catch (Exception ex) { AppendLog("No se pudo leer el registro de cambios (" + ex.Message + "); Revertir todo no podrá usarlo.", "warn", "Seguridad"); }
        }

        // cambios.json lives in the user's profile but its ops run as administrator. Only ops that put back something
        // the catalog itself touches are accepted, so a tampered file cannot smuggle arbitrary changes in.
        private bool IsAllowedChange(Dictionary<string, object> change)
        {
            object raw;
            if (!change.TryGetValue("restoreOps", out raw) || !(raw is IEnumerable) || raw is string) return false;
            return ((IEnumerable)raw).Cast<object>().All(item => item is Dictionary<string, object> && IsAllowedRestoreOp((Dictionary<string, object>)item));
        }

        // Built once per catalog instead of once per journal operation.
        private HashSet<string> _catalogOps;
        private object _catalogOpsSource;

        private HashSet<string> CatalogOps()
        {
            if (_catalogOps == null || !ReferenceEquals(_catalogOpsSource, _tweaks))
            {
                var index = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var tweak in _tweaks)
                foreach (string field in new[] { "applyOps", "undoOps" })
                foreach (var op in ConvertToDictList(tweak.ContainsKey(field) ? tweak[field] : null))
                {
                    string type = GetStr(op, "type"), name = GetStr(op, "name");
                    if (type == "service_stop") index.Add("service:" + name);
                    else if (type == "powercfg")
                    {
                        string[] parts = GetStr(op, "args").Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                        if (parts.Length == 3 && parts[0] == "/duplicatescheme") index.Add("scheme:" + parts[2]);
                        if (parts.Length == 5) index.Add("power:" + parts[2] + " " + parts[3]);
                    }
                    else if (type.StartsWith("reg_", StringComparison.Ordinal))
                    {
                        string path = GetStr(op, "hive") + "\\" + GetStr(op, "key");
                        index.Add(type == "reg_delete_tree" ? "tree:" + path : "value:" + path + "\0" + name);
                    }
                }
                _catalogOps = index;
                _catalogOpsSource = _tweaks;
            }
            return _catalogOps;
        }

        internal bool IsAllowedRestoreOp(Dictionary<string, object> op)
        {
            var catalog = CatalogOps();
            var ignore = StringComparison.OrdinalIgnoreCase;
            string type = GetStr(op, "type");
            if (IsServiceStartDelete(op)) return false;
            if (type == "appx_install") return IsAllowedAppxPackage(GetStr(op, "name"));
            if (type == "reg_value" || type == "reg_delete")
            {
                string hive = GetStr(op, "hive"), key = GetStr(op, "key"), name = GetStr(op, "name");
                if (hive != "HKLM" && hive != "HKCU") return false;
                if (type == "reg_value")
                {
                    // The place alone is not enough: a value must come back with a type Blackwall can write, and a
                    // service only as automatic (2), manual (3) or disabled (4), never as a boot or system driver.
                    RegistryValueKind kind;
                    if (!Enum.TryParse(GetStr(op, "kind"), out kind) || kind == RegistryValueKind.None || kind == RegistryValueKind.Unknown) return false;
                    if (ServiceStartName(op) != null)
                    {
                        long start;
                        if (kind != RegistryValueKind.DWord || !long.TryParse(Convert.ToString(op["value"], System.Globalization.CultureInfo.InvariantCulture), out start) || start < 2 || start > 4) return false;
                    }
                }
                // A startup program's on/off switch: harmless to put back, whatever the program is called.
                if (key.IndexOf('\0') >= 0 || name.IndexOf('\0') >= 0) return false;
                if (IsStartupApprovedKey(key) && (type == "reg_delete" || GetStr(op, "kind") == "Binary")) return true;
                string path = hive + "\\" + key;
                if (catalog.Contains("value:" + path + "\0" + name)) return true;
                for (int end = path.Length; end > 0; end = path.LastIndexOf('\\', end - 1))
                    if (catalog.Contains("tree:" + path.Substring(0, end))) return true;
                return false;
            }
            if (type == "service_start") return catalog.Contains("service:" + GetStr(op, "name"));
            if (type != "powercfg") return false;
            string args = GetStr(op, "args");
            const string guid = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";
            if (Regex.IsMatch(args, "^/setactive (scheme_current|" + guid + ")$", RegexOptions.IgnoreCase)) return true;
            if (Regex.IsMatch(args, "^/hibernate (on|off|/size [0-9]{1,3})$", RegexOptions.IgnoreCase)) return true;
            Match delete = Regex.Match(args, "^/delete (" + guid + ")$", RegexOptions.IgnoreCase);
            if (delete.Success && delete.Groups[1].Value.Equals(RepairSchemeGuid, ignore)) return true;
            if (delete.Success) return catalog.Contains("scheme:" + delete.Groups[1].Value);
            Match index = Regex.Match(args, "^/set(ac|dc)valueindex " + guid + " (\\S+) (\\S+) [0-9]+$", RegexOptions.IgnoreCase);
            return index.Success && catalog.Contains("power:" + index.Groups[2].Value + " " + index.Groups[3].Value);
        }

        private FileStream _systemChangeLock;

        // One system change at a time, also across two open copies of Blackwall: the lock file sits next to the
        // journal, and the journal is re-read under it so neither copy overwrites the other's history.
        private string _changeOrigin, _changeSession;

        private bool TryBeginSystemChange(string origin)
        {
            if (_systemChangeLock != null) { SetStatus("Espera a que termine el cambio en curso", "Blackwall hace un cambio a la vez"); return false; }
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_changesPath));
                _systemChangeLock = new FileStream(_changesPath + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose);
            }
            catch (Exception ex)
            {
                if (!(ex is IOException) && !(ex is UnauthorizedAccessException)) throw;
                SetStatus("Otra ventana de Blackwall está cambiando el sistema", "Espera a que termine");
                return false;
            }
            LoadJournal();
            _changeOrigin = origin;
            _changeSession = DateTime.Now.ToString("HHmmss");
            WriteChangeLog("==== INICIO #" + _changeSession + " · origen: " + origin + " · Blackwall " + Assembly.GetExecutingAssembly().GetName().Version.ToString(3)
                + " · Windows " + Convert.ToString(Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber", "?"))
                + " · " + (IsAdministrator() ? "administrador" : "SIN permisos de administrador") + " · " + _changes.Count + " cambios guardados ====");
            return true;
        }

        private void EndSystemChange()
        {
            _cachedPages.Clear();
            if (_systemChangeLock == null) return;
            WriteChangeLog("==== FIN #" + _changeSession + " · " + _changeOrigin + " · " + _changes.Count + " cambios guardados ====");
            _changeOrigin = _changeSession = null;
            _systemChangeLock.Dispose();
            _systemChangeLock = null;
        }

        // Throws on failure: a change must never run unless its prior values are safely on disk.
        private void SaveJournal()
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_changesPath));
            string temp = _changesPath + ".tmp";
            // Flushed to the disk before it replaces the journal: a power cut right after a change never leaves it empty.
            byte[] bytes = new UTF8Encoding(false).GetBytes(_json.Serialize(new Dictionary<string, object> { { "restorePoint", _restorePointRecord }, { "changes", _changes } }));
            using (var stream = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None)) { stream.Write(bytes, 0, bytes.Length); stream.Flush(true); }
            ReplaceFileWithRetry(temp, _changesPath);
        }

        private void OnSystemMotionChanged(object sender, System.ComponentModel.PropertyChangedEventArgs e)
        {
            if (e.PropertyName == "ClientAreaAnimation") Dispatcher.BeginInvoke(new Action(UpdateMotionPreference));
        }

        private SmoothScrollViewer CreateSmoothScroller()
        {
            var viewer = new SmoothScrollViewer { ReduceMotion = !MotionAllowed };
            viewer.OffsetChanged += StopScrollEffects;
            _scrollViewers.Add(viewer);
            return viewer;
        }

        private void UpdateMotionPreference()
        {
            foreach (var viewer in _scrollViewers) viewer.ReduceMotion = !MotionAllowed;
            if (_motionToggle != null)
            {
                _motionToggle.Content = NavContent(_reduceMotion ? "" : "", _sidebarCollapsed ? (_reduceMotion ? "Reducido" : "Animado") : (_reduceMotion ? "Movimiento reducido" : "Animaciones activas"), _sidebarCollapsed);
                _motionToggle.HorizontalContentAlignment = _sidebarCollapsed ? HorizontalAlignment.Center : HorizontalAlignment.Left;
                _motionToggle.Padding = _sidebarCollapsed ? new Thickness(0, 8, 0, 7) : new Thickness(14, 10, 10, 10);
                _motionToggle.ToolTip = _reduceMotion ? "Activar animaciones" : "Reducir movimiento";
                System.Windows.Automation.AutomationProperties.SetName(_motionToggle, Convert.ToString(_motionToggle.ToolTip));
            }
            if (!MotionAllowed && _mainScroll != null)
            {
                StopScrollEffects();
                BeginAnimation(SidebarWidthProperty, null);
                _sidebarBorder.Width = _sidebarCollapsed ? 72 : 248;
                _mainScroll.BeginAnimation(OpacityProperty, null);
                _mainScroll.RenderTransform = Transform.Identity;
                FrameworkElement page = _mainScroll.Content as FrameworkElement;
                if (page != null)
                {
                    page.BeginAnimation(OpacityProperty, null); page.RenderTransform = Transform.Identity;
                    foreach (var card in MotionCards(page).OfType<MaterialCard>()) card.StopMotion();
                }
                _logoBox.BeginAnimation(OpacityProperty, null);
                foreach (var button in _motionButtons)
                {
                    var frame = button.Template.FindName("Frame", button) as Border;
                    var sheen = button.Template.FindName("Sheen", button) as Border;
                    if (frame != null) frame.RenderTransform = Transform.Identity;
                    if (sheen != null) { sheen.Background = null; sheen.BorderBrush = null; }
                    var scale = button.RenderTransform as ScaleTransform;
                    if (scale != null) { scale.BeginAnimation(ScaleTransform.ScaleXProperty, null); scale.BeginAnimation(ScaleTransform.ScaleYProperty, null); }
                }
            }
            UpdateAmbientMotion();
            UpdateActivityPanel();
        }

        private void UpdateAmbientMotion()
        {
            if (_network != null) _network.SetRunning(MotionAllowed && IsVisible && IsActive && WindowState != WindowState.Minimized);
            SetDashboardEdgeMotion(MotionAllowed && IsVisible && IsActive && WindowState != WindowState.Minimized && _activeTab == "hardware" && _readTasks.ContainsKey("hardware"));
            SetScanEdgeMotion(MotionAllowed && IsVisible && IsActive && WindowState != WindowState.Minimized && _activeTab == "hardware" && _readTasks.ContainsKey("hardware"));
            SetCeitoMotion(MotionAllowed && IsVisible && IsActive && WindowState != WindowState.Minimized && _activeTab == "ceito" && !_ceitoUnlocked);
        }

        // A slow decorative turn needs no more than 30 fps; at 60 it kept the whole window recomposing at full rate.
        private static DoubleAnimation SlowSpin(double seconds)
        {
            var spin = new DoubleAnimation(0, 360, TimeSpan.FromSeconds(seconds)) { RepeatBehavior = RepeatBehavior.Forever };
            Timeline.SetDesiredFrameRate(spin, 30);
            return spin;
        }

        private void SetDashboardEdgeMotion(bool running)
        {
            if (_dashboardEdgeRotation == null) return;
            if (running && !_dashboardEdgeRotation.HasAnimatedProperties)
                _dashboardEdgeRotation.BeginAnimation(RotateTransform.AngleProperty, SlowSpin(9));
            else if (!running && _dashboardEdgeRotation.HasAnimatedProperties)
                _dashboardEdgeRotation.BeginAnimation(RotateTransform.AngleProperty, null);
        }

        private void SetScanEdgeMotion(bool running)
        {
            if (running && !_scanEdgeRotation.HasAnimatedProperties)
                _scanEdgeRotation.BeginAnimation(RotateTransform.AngleProperty, SlowSpin(4));
            else if (!running && _scanEdgeRotation.HasAnimatedProperties)
                _scanEdgeRotation.BeginAnimation(RotateTransform.AngleProperty, null);
        }

        private void AnimateEntrance(FrameworkElement element, double distance, int milliseconds)
        {
            if (!MotionAllowed) return;
            var translate = new TranslateTransform();
            element.RenderTransform = translate;
            translate.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(distance, 0, TimeSpan.FromMilliseconds(milliseconds)) { EasingFunction = PageEase, FillBehavior = FillBehavior.Stop });
            element.BeginAnimation(OpacityProperty, new DoubleAnimation(0.65, 1, TimeSpan.FromMilliseconds(milliseconds)) { FillBehavior = FillBehavior.Stop });
        }

        private void StopEntrances()
        {
            foreach (var element in _motionEntrances)
            {
                element.BeginAnimation(OpacityProperty, null);
                var translate = element.RenderTransform as TranslateTransform;
                if (translate != null) translate.BeginAnimation(TranslateTransform.YProperty, null);
                element.RenderTransform = Transform.Identity;
            }
            _motionEntrances.Clear();
            _revealedCards.Clear();
        }

        private static FrameworkElement FindSearchTarget(DependencyObject node, string id)
        {
            var element = node as FrameworkElement;
            if (element != null && (element.Tag as string) == id) return element;
            foreach (var child in LogicalTreeHelper.GetChildren(node).OfType<DependencyObject>())
            {
                var match = FindSearchTarget(child, id);
                if (match != null) return match;
            }
            return null;
        }

        private IEnumerable<FrameworkElement> MotionCards(DependencyObject node)
        {
            FrameworkElement element = node as FrameworkElement;
            if (element != null && element.Uid == "motion-card") { yield return element; yield break; }
            foreach (object child in LogicalTreeHelper.GetChildren(node))
            {
                DependencyObject dependency = child as DependencyObject;
                if (dependency != null) foreach (var card in MotionCards(dependency)) yield return card;
            }
        }

        private static readonly CubicEase PageEase = (CubicEase)new CubicEase { EasingMode = EasingMode.EaseOut }.GetAsFrozen();

        private void AnimatePage(FrameworkElement page)
        {
            if (_mainScroll.Content != page) return;
            StopEntrances();
            if (!MotionAllowed || IsScrollActive()) return;
            _motionPage = page;
            _pageMotionCards = MotionCards(page).ToList();
            RevealVisibleCards(page);
        }

        private void RevealVisibleCards(FrameworkElement page)
        {
            if (!MotionAllowed || page != _mainScroll.Content || page != _motionPage) return;
            int index = 0;
            foreach (var card in _pageMotionCards)
            {
                if (card.Visibility == Visibility.Collapsed || _revealedCards.Contains(card) || card.ActualHeight <= 0) continue;
                Point position;
                try { position = card.TransformToAncestor(_mainScroll).Transform(new Point(0, 0)); }
                catch (InvalidOperationException) { continue; }
                if (position.Y + card.ActualHeight <= 0 || position.Y >= _mainScroll.ActualHeight) continue;
                _revealedCards.Add(card);
                double delay = Math.Min(index++ * 12, 36);
                var translate = new TranslateTransform();
                card.RenderTransform = translate;
                var slide = new DoubleAnimationUsingKeyFrames { FillBehavior = FillBehavior.Stop };
                slide.KeyFrames.Add(new LinearDoubleKeyFrame(3, KeyTime.FromTimeSpan(TimeSpan.Zero)));
                slide.KeyFrames.Add(new LinearDoubleKeyFrame(3, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(delay))));
                slide.KeyFrames.Add(new EasingDoubleKeyFrame(0, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(delay + 135)), PageEase));
                translate.BeginAnimation(TranslateTransform.YProperty, slide);
                var reveal = new DoubleAnimationUsingKeyFrames { FillBehavior = FillBehavior.Stop };
                reveal.KeyFrames.Add(new LinearDoubleKeyFrame(0.82, KeyTime.FromTimeSpan(TimeSpan.Zero)));
                reveal.KeyFrames.Add(new LinearDoubleKeyFrame(0.82, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(delay))));
                reveal.KeyFrames.Add(new EasingDoubleKeyFrame(1, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(delay + 135)), PageEase));
                card.BeginAnimation(OpacityProperty, reveal);
                _motionEntrances.Add(card);
            }
        }

        private void OnMotionButtonLoaded(object sender, RoutedEventArgs args)
        {
            var button = sender as Button;
            if (button == null) return;
            _motionButtons.Add(button);
            if ((bool)button.GetValue(MotionWiredProperty)) return;
            button.SetValue(MotionWiredProperty, true);
            button.Unloaded += (s, e) => _motionButtons.Remove(button);
            button.MouseEnter += (s, e) => PlayButtonSheen(button);
            button.GotKeyboardFocus += (s, e) => PlayButtonSheen(button);
            button.LostKeyboardFocus += (s, e) =>
            {
                var frame = button.Template.FindName("Frame", button) as Border;
                if (frame != null) frame.RenderTransform = Transform.Identity;
            };
            button.MouseLeave += (s, e) =>
            {
                var frame = button.Template.FindName("Frame", button) as Border;
                var move = frame == null ? null : frame.RenderTransform as TranslateTransform;
                if (move != null) move.BeginAnimation(TranslateTransform.YProperty, MotionAllowed && !IsScrollActive()
                    ? new DoubleAnimation(move.Y, 0, TimeSpan.FromMilliseconds(180)) : null);
            };
        }

        private bool IsScrollActive()
        {
            foreach (var viewer in _scrollViewers) if (viewer.IsScrolling) return true;
            return false;
        }

        private readonly HashSet<Border> _activeSheens = new HashSet<Border>();

        private void StopScrollEffects()
        {
            StopEntrances();
            foreach (var edge in _activeSheens)
            {
                var brush = edge.BorderBrush as LinearGradientBrush;
                var sweep = brush == null ? null : brush.RelativeTransform as TranslateTransform;
                if (sweep != null) sweep.BeginAnimation(TranslateTransform.XProperty, null);
                edge.BorderBrush = null;
            }
            _activeSheens.Clear();
            foreach (var card in _pageMotionCards.OfType<MaterialCard>()) card.StopMotion();
        }

        private void PlayButtonSheen(Button button)
        {
            if (!MotionAllowed || IsScrollActive() || !button.IsEnabled) return;
            var sheen = button.Template.FindName("Sheen", button) as Border;
            var frame = button.Template.FindName("Frame", button) as Border;
            if (sheen == null || frame == null) return;
            var brush = new LinearGradientBrush();
            brush.StartPoint = new Point(0, 0);
            brush.EndPoint = new Point(1, 0.4);
            brush.GradientStops.Add(new GradientStop(Colors.Transparent, 0.40));
            brush.GradientStops.Add(new GradientStop(Color.FromArgb(_isDark ? (byte)230 : (byte)90, 231, 237, 247), 0.5));
            brush.GradientStops.Add(new GradientStop(Color.FromArgb(_isDark ? (byte)145 : (byte)75, 245, 86, 78), 0.55));
            brush.GradientStops.Add(new GradientStop(Colors.Transparent, 0.60));
            var sweep = new TranslateTransform();
            brush.RelativeTransform = sweep;
            sheen.Background = null;
            sheen.BorderBrush = brush;
            var reflection = new DoubleAnimation(-1.3, 1.3, TimeSpan.FromMilliseconds(520)) { FillBehavior = FillBehavior.Stop };
            _activeSheens.Add(sheen);
            reflection.Completed += (s, e) => { if (sheen.BorderBrush == brush) { sheen.BorderBrush = null; _activeSheens.Remove(sheen); } };
            sweep.BeginAnimation(TranslateTransform.XProperty, reflection);
            var lift = frame.RenderTransform as TranslateTransform;
            if (lift == null) { lift = new TranslateTransform(); frame.RenderTransform = lift; }
            lift.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(lift.Y, -1, TimeSpan.FromMilliseconds(160)) { EasingFunction = PageEase });
        }

        private void PlaySearchSheen(Border edge)
        {
            if (!MotionAllowed || IsScrollActive()) return;
            var brush = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(1, .25) };
            brush.GradientStops.Add(new GradientStop(Colors.Transparent, .38));
            brush.GradientStops.Add(new GradientStop(Color.FromArgb(_isDark ? (byte)220 : (byte)130, 225, 67, 73), .5));
            brush.GradientStops.Add(new GradientStop(Colors.Transparent, .62));
            var sweep = new TranslateTransform(); brush.RelativeTransform = sweep; edge.BorderBrush = brush;
            var animation = new DoubleAnimation(-1.3, 1.3, TimeSpan.FromMilliseconds(650)) { FillBehavior = FillBehavior.Stop };
            _activeSheens.Add(edge);
            animation.Completed += (s, e) => { if (edge.BorderBrush == brush) { edge.BorderBrush = Brushes.Transparent; _activeSheens.Remove(edge); } };
            sweep.BeginAnimation(TranslateTransform.XProperty, animation);
        }

        private void ToggleSidebar()
        {
            double from = _sidebarBorder.Width;
            _sidebarCollapsed = !_sidebarCollapsed;
            ApplySidebarState();
            SaveUiPreferences();
            double target = _sidebarCollapsed ? 72 : 248;
            SetValue(SidebarWidthProperty, target);
            if (MotionAllowed)
                BeginAnimation(SidebarWidthProperty, new DoubleAnimation(from, target, TimeSpan.FromMilliseconds(210)) { EasingFunction = PageEase, FillBehavior = FillBehavior.Stop });
        }

        private void ApplySidebarState()
        {
            _sidebarColumn.Width = new GridLength(72);
            _sidebarBorder.Width = _sidebarCollapsed ? 72 : 248;
            if (_sidebarScrim != null) _sidebarScrim.Visibility = _sidebarCollapsed ? Visibility.Collapsed : Visibility.Visible;
            _sidebarBorder.Padding = new Thickness(_sidebarCollapsed ? 6 : 14, 16, _sidebarCollapsed ? 6 : 14, 16);
            foreach (var element in _expandedSidebarElements) element.Visibility = _sidebarCollapsed ? Visibility.Collapsed : Visibility.Visible;
            foreach (var button in _navButtons.Values)
            {
                var item = (string[])button.Tag;
                button.Content = NavContent(item[0], item[1], _sidebarCollapsed);
                button.HorizontalContentAlignment = _sidebarCollapsed ? HorizontalAlignment.Center : HorizontalAlignment.Left;
                button.Padding = _sidebarCollapsed ? new Thickness(0, 8, 0, 7) : new Thickness(14, 10, 10, 10);
            }
            _sidebarToggle.Content = NavContent("", _sidebarCollapsed ? null : "Contraer menú", _sidebarCollapsed);
            _sidebarToggle.HorizontalContentAlignment = _sidebarCollapsed ? HorizontalAlignment.Center : HorizontalAlignment.Left;
            _sidebarToggle.Padding = _sidebarCollapsed ? new Thickness(0, 10, 0, 10) : new Thickness(14, 10, 10, 10);
            _sidebarToggle.ToolTip = _sidebarCollapsed ? "Expandir menú" : "Contraer menú";
            System.Windows.Automation.AutomationProperties.SetName(_sidebarToggle, Convert.ToString(_sidebarToggle.ToolTip));
            UpdateMotionPreference();
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct NativePoint { public int X, Y; }
        [StructLayout(LayoutKind.Sequential)]
        private struct NativeRect { public int Left, Top, Right, Bottom; }
        [StructLayout(LayoutKind.Sequential)]
        private struct MinMaxInfo
        {
            public NativePoint Reserved, MaxSize, MaxPosition, MinTrackSize, MaxTrackSize;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct MonitorInfo
        {
            public int Size;
            public NativeRect Monitor, Work;
            public int Flags;
        }
        [DllImport("user32.dll")]
        private static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint flags);
        [DllImport("user32.dll", CharSet = CharSet.Auto)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetMonitorInfo(IntPtr monitor, ref MonitorInfo info);

        private static Rect CalculateMaximizedBounds(Rect monitor, Rect work)
        {
            return new Rect(work.Left - monitor.Left, work.Top - monitor.Top, work.Width, work.Height);
        }

        private IntPtr WindowBoundsHook(IntPtr hwnd, int message, IntPtr wParam, IntPtr lParam, ref bool handled)
        {
            const int WM_GETMINMAXINFO = 0x0024;
            if (message != WM_GETMINMAXINFO) return IntPtr.Zero;
            MonitorInfo monitor = new MonitorInfo { Size = Marshal.SizeOf(typeof(MonitorInfo)) };
            if (!GetMonitorInfo(MonitorFromWindow(hwnd, 2), ref monitor)) return IntPtr.Zero;
            Rect bounds = CalculateMaximizedBounds(
                new Rect(monitor.Monitor.Left, monitor.Monitor.Top, monitor.Monitor.Right - monitor.Monitor.Left, monitor.Monitor.Bottom - monitor.Monitor.Top),
                new Rect(monitor.Work.Left, monitor.Work.Top, monitor.Work.Right - monitor.Work.Left, monitor.Work.Bottom - monitor.Work.Top));
            MinMaxInfo info = (MinMaxInfo)Marshal.PtrToStructure(lParam, typeof(MinMaxInfo));
            info.MaxPosition.X = (int)bounds.X;
            info.MaxPosition.Y = (int)bounds.Y;
            info.MaxSize.X = (int)bounds.Width;
            info.MaxSize.Y = (int)bounds.Height;
            Marshal.StructureToPtr(info, lParam, false);
            handled = true;
            return IntPtr.Zero;
        }

        private bool IsAdministrator()
        {
            try
            {
                WindowsIdentity id = WindowsIdentity.GetCurrent();
                WindowsPrincipal principal = new WindowsPrincipal(id);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }

        internal void RelaunchAsAdministrator()
        {
            try
            {
                string exePath = Process.GetCurrentProcess().MainModule.FileName;
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = exePath,
                    UseShellExecute = true,
                    Verb = "runas"
                };
                Process.Start(psi);
                Application.Current.Shutdown();
            }
            catch (Exception ex)
            {
                AppendLog("Elevación UAC cancelada por el usuario: " + ex.Message, "WARN");
            }
        }

        // ====================================================================
        // LECTURA DE CATÁLOGOS JSON EMBEBIDOS
        // ====================================================================
        private string ReadEmbeddedResource(string resourceName)
        {
            using (Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(resourceName))
            {
                if (stream == null) throw new InvalidDataException("Falta el catálogo embebido " + resourceName);
                using (var reader = new StreamReader(stream, Encoding.UTF8)) return reader.ReadToEnd();
            }
        }

        private void LoadEmbeddedCatalogs()
        {
            try
            {
                string tweaksRaw = ReadEmbeddedResource("tweaks.json");
                var tweaksRoot = _json.Deserialize<Dictionary<string, object>>(tweaksRaw);
                _tweaks = ConvertToDictList(tweaksRoot["tweaks"]);

                string appsRaw = ReadEmbeddedResource("apps.json");
                var appsRoot = _json.Deserialize<Dictionary<string, object>>(appsRaw);
                _apps = ConvertToDictList(appsRoot["apps"]);

                _appCategories.Clear();
                _appCategories.Add("Todas");
                if (appsRoot.ContainsKey("categories") && appsRoot["categories"] is IEnumerable)
                {
                    foreach (object c in (IEnumerable)appsRoot["categories"])
                        _appCategories.Add(Convert.ToString(c));
                }

                string verRaw = ReadEmbeddedResource("version.json");
                _versionInfo = _json.Deserialize<Dictionary<string, object>>(verRaw);
            }
            catch (Exception ex)
            {
                AppendLog("Error cargando catálogos JSON: " + ex.Message, "ERROR");
            }
        }

        // ====================================================================
        // MOTOR NATIVO WMI / REGISTRO / RED EN C# (ULTRARRÁPIDO < 350ms)
        // ====================================================================
        private void InitializeActivityPanel()
        {
            _scanEdgeBrush = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(1, 1), RelativeTransform = _scanEdgeRotation };
            _scanEdgeBrush.GradientStops.Add(new GradientStop(ColorHex("#4E101C"), 0));
            _scanEdgeBrush.GradientStops.Add(new GradientStop(ColorHex("#FF665D"), 0.25));
            _scanEdgeBrush.GradientStops.Add(new GradientStop(ColorHex("#8D1529"), 0.53));
            _scanEdgeBrush.GradientStops.Add(new GradientStop(ColorHex("#FFC0A4"), 0.78));
            _scanEdgeBrush.GradientStops.Add(new GradientStop(ColorHex("#4E101C"), 1));
            StackPanel body = new StackPanel();
            _activityTitle = new TextBlock { Foreground = TextPrimary, FontSize = 14, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap };
            _activityDetail = new TextBlock { Foreground = TextSecondary, FontSize = 12, Margin = new Thickness(0, 8, 0, 12), TextWrapping = TextWrapping.Wrap, MaxHeight = 100 };
            _activityProgress = new ProgressBar { Height = 4, Maximum = 100, Foreground = CyberCyanBrush, Background = BgElevated, BorderThickness = new Thickness(0) };
            StackPanel actions = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 12, 0, 0) };
            _activityRetry = CreateStyledButton("Intentar de nuevo", true);
            _activityDismiss = CreateStyledButton("Cerrar", false);
            _activityDismiss.Margin = new Thickness(8, 0, 0, 0);
            _activityRetry.Click += async (s, e) => await RetryReadAsync(Convert.ToString(_activityRetry.Tag));
            _activityDismiss.Click += (s, e) =>
            {
                _readErrors.Remove(Convert.ToString(_activityDismiss.Tag));
                UpdateActivityPanel();
            };
            actions.Children.Add(_activityRetry);
            actions.Children.Add(_activityDismiss);
            body.Children.Add(_activityTitle);
            body.Children.Add(_activityDetail);
            body.Children.Add(_activityProgress);
            body.Children.Add(actions);
            _activityPanel = new Border
            {
                Width = 370, Padding = new Thickness(20), Margin = new Thickness(24),
                Background = BgSidebar, BorderBrush = CyberCyanBrush, BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(16),
                HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Bottom,
                Visibility = Visibility.Collapsed, Child = body
            };
            System.Windows.Automation.AutomationProperties.SetLiveSetting(_activityPanel, System.Windows.Automation.AutomationLiveSetting.Polite);
            Grid.SetRow(_activityPanel, 1);
            Panel.SetZIndex(_activityPanel, 10);
            _rootGrid.Children.Add(_activityPanel);
        }

        private async Task RetryReadAsync(string key)
        {
            _readErrors.Remove(key);
            string moduleKey = key == "winutil" ? "tweaks" : key;
            Task read = LoadModuleAsync(moduleKey);
            if ((_activeTab == "hardware" && moduleKey == "hardware" && _hardware == null) ||
                (_activeTab == "winutil" && moduleKey == "tweaks" && !_loadedModules.Contains("tweaks")))
                RenderCurrentTab();
            await read;
        }

        private Task LoadModuleAsync(string key)
        {
            switch (key)
            {
                case "hardware": return RefreshHardwareNativeAsync();
                case "tweaks": return RefreshTweaksStateNativeAsync();
                case "apps": return RefreshInstalledAppsNativeAsync();
                case "monitor": return RefreshLiveScriptsNativeAsync();
                case "safety": return RefreshRestorePointsNativeAsync();
                default: return Task.FromResult(0);
            }
        }

        private string CurrentModuleKey()
        {
            return _activeTab == "winutil" || _activeTab == "ceito" ? "tweaks" : _activeTab;
        }

        private Task RunReadAsync(string key, string label, Func<Task> read, bool background = false)
        {
            Task pending;
            if (_readTasks.TryGetValue(key, out pending)) return pending;
            _readErrors.Remove(key);
            _readLabels[key] = label;
            _readProgress.Remove(key);
            if (key == "hardware") { _readProgress[key] = 0; _readLabels[key] = "Consultando identidad del equipo y otras piezas en paralelo"; }
            Task task = CompleteReadAsync(key, read, background);
            _readTasks[key] = task;
            if (!background) UpdateActivityPanel();
            return task;
        }

        private async Task CompleteReadAsync(string key, Func<Task> read, bool background)
        {
            await Task.Yield();
            try
            {
                await read();
                _loadedModules.Add(key);
                if (key != "hardware" && !background) SetStatus("Lectura completada: " + _readLabels[key], "Listo");
            }
            catch (Exception ex)
            {
                background = false;
                _readErrors[key] = ex.Message;
                AppendLog(_readLabels[key] + ": " + ex.Message, "ERROR");
                SetStatus("No se pudo completar " + _readLabels[key].ToLowerInvariant(), "Reintento disponible");
            }
            finally
            {
                _readTasks.Remove(key);
                if (key == "monitor") _cachedPages.Remove(key);
                else _cachedPages.Clear();
                // A changed process list only rebuilds its own card: the activity log keeps its rows and scroll position.
                if (CurrentModuleKey() == key && key == "monitor" && _monitorProcessPanel != null) { if (!background || _monitorProcessesChanged) RebuildProcessList(); }
                else if (key == "tweaks" && _activeTab == "winutil" && _syncWinUtilPreferences != null && !_readErrors.ContainsKey(key))
                {
                    SyncWinUtilSelectionVisuals();
                    UpdateWinUtilLeftovers();
                    _syncWinUtilPreferences();
                }
                else if (_activeTab == "hardware" && _hardware != null && (key == "safety" || key == "tweaks")) RenderCurrentTab();
                else if (CurrentModuleKey() == key && (!background || key != "monitor" || _monitorProcessesChanged)) RenderCurrentTab();
                if (!background) UpdateActivityPanel();
            }
        }

        private void ReportReadProgress(string key, int completed, int total, string detail)
        {
            RunOnUi(() =>
            {
                _readProgress[key] = total > 0 ? Math.Min(100, completed * 100 / total) : -1;
                string[] nextHardware = { "placa base y seguridad", "procesador", "memoria y sistema", "almacenamiento", "gráficos", "batería", "red e inventario" };
                _readLabels[key] = key == "hardware" ? "Etapa completada: " + detail + (completed > 0 && completed <= nextHardware.Length ? "\nSiguiente etapa del informe: " + nextHardware[completed - 1] : "") : detail;
                UpdateActivityPanel();
            });
        }

        private void UpdateActivityPanel()
        {
            if (_activityPanel == null) return;
            string key = CurrentModuleKey();
            if (!_readTasks.ContainsKey(key) && !_readErrors.ContainsKey(key))
                key = _readTasks.Keys.FirstOrDefault();
            bool failed = key != null && _readErrors.ContainsKey(key);
            bool busy = key != null && _readTasks.ContainsKey(key);
            bool scan = key == "hardware" && _activeTab == "hardware" && busy && !failed;
            bool firstScan = scan && _hardware == null;
            bool entering = _activityPanel.Visibility != Visibility.Visible && (busy || failed);
            _activityPanel.Visibility = busy || failed ? Visibility.Visible : Visibility.Collapsed;
            _activityPanel.HorizontalAlignment = firstScan ? HorizontalAlignment.Center : HorizontalAlignment.Right;
            _activityPanel.VerticalAlignment = firstScan ? VerticalAlignment.Center : VerticalAlignment.Bottom;
            _activityPanel.BorderThickness = new Thickness(scan ? 2.5 : 1);
            _activityPanel.Width = firstScan ? 440 : 370;
            if (entering && scan && MotionAllowed) _activityPanel.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(200)) { FillBehavior = FillBehavior.Stop });
            SetScanEdgeMotion(scan && MotionAllowed && IsVisible && IsActive && WindowState != WindowState.Minimized);
            SetDashboardEdgeMotion(scan && MotionAllowed && IsVisible && IsActive && WindowState != WindowState.Minimized);
            if (!busy && !failed) return;
            _activityTitle.Text = failed ? "No se pudo completar la lectura" : key == "hardware" || (key == "tweaks" && _hardware == null) ? "Detectando el equipo…" : "Lectura en curso";
            _activityDetail.Text = failed ? _readLabels[key] + "\n" + _readErrors[key] : _readLabels[key];
            _activityPanel.BorderBrush = failed ? RiskHighText : scan ? (Brush)_scanEdgeBrush : CyberCyanBrush;
            _activityProgress.Visibility = failed ? Visibility.Collapsed : Visibility.Visible;
            int progress;
            bool measured = _readProgress.TryGetValue(key, out progress) && progress >= 0;
            _activityProgress.IsIndeterminate = !measured && MotionAllowed;
            _activityProgress.Value = measured ? progress : 0;
            if (!failed && measured) _activityDetail.Text += " · " + progress + "% de etapas completadas";
            _activityRetry.Visibility = failed ? Visibility.Visible : Visibility.Collapsed;
            _activityDismiss.Visibility = failed ? Visibility.Visible : Visibility.Collapsed;
            _activityRetry.Tag = key;
            _activityDismiss.Tag = key;
        }

        private Task RefreshHardwareNativeAsync()
        {
            return RunReadAsync("hardware", "Auditoría de hardware", RefreshHardwareCoreAsync);
        }

        private async Task RefreshHardwareCoreAsync()
        {
            Stopwatch sw = Stopwatch.StartNew();

            var report = await Task.Run(() =>
            {
                var result = new Dictionary<string, object>();
                // Las consultas independientes se solapan para no sumar sus latencias al arranque.
                var cpuRead = Task.Run(() => QueryFirstWmi("root\\CIMV2", "SELECT Name, Architecture, SocketDesignation, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed, CurrentClockSpeed, L2CacheSize, L3CacheSize, VirtualizationFirmwareEnabled, LoadPercentage FROM Win32_Processor", true));
                var planRead = Task.Run(() =>
                {
                    int exitCode;
                    string plan = RunSystemToolDirect("powercfg.exe", "/getactivescheme", out exitCode, 3000);
                    Match name = Regex.Match(plan, @"\((.+)\)\s*$");
                    return exitCode == 0 && name.Success ? name.Groups[1].Value : "Sin datos";
                });
                var tpmRead = Task.Run(() => QueryFirstWmi("root\\CIMV2\\Security\\MicrosoftTpm", "SELECT SpecVersion FROM Win32_Tpm"));
                var diskRead = Task.Run(() => QueryAllWmi("root\\Microsoft\\Windows\\Storage", "SELECT DeviceId, FriendlyName, SerialNumber, MediaType, BusType, Size, HealthStatus FROM MSFT_PhysicalDisk", false, 15));
                // Which physical disk holds Windows: SSD-only tweaks must look at that disk, not at "any" disk.
                var systemDiskRead = Task.Run(() => QueryAllWmi("root\\Microsoft\\Windows\\Storage", "SELECT DiskNumber FROM MSFT_Partition WHERE DriveLetter = '" + Path.GetPathRoot(Environment.SystemDirectory).Substring(0, 1) + "'", false, 15));

                var enclosure = QueryFirstWmi("root\\CIMV2", "SELECT ChassisTypes, Manufacturer, SerialNumber FROM Win32_SystemEnclosure");
                var bios = QueryFirstWmi("root\\CIMV2", "SELECT Manufacturer, SMBIOSBIOSVersion, ReleaseDate, SerialNumber FROM Win32_BIOS");
                var csProd = QueryFirstWmi("root\\CIMV2", "SELECT IdentifyingNumber, UUID, Version FROM Win32_ComputerSystemProduct");
                var cs = QueryFirstWmi("root\\CIMV2", "SELECT Manufacturer, Model, SystemSKUNumber, TotalPhysicalMemory FROM Win32_ComputerSystem", true);
                var batWin32 = QueryFirstWmi("root\\CIMV2", "SELECT BatteryStatus, EstimatedChargeRemaining, Chemistry FROM Win32_Battery");

                int[] laptopCodes = new int[] { 8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32 };
                List<int> chassisTypes = new List<int>();
                bool isLaptop = batWin32.Count > 0;
                if (enclosure.ContainsKey("ChassisTypes") && enclosure["ChassisTypes"] is IEnumerable)
                {
                    foreach (object c in (IEnumerable)enclosure["ChassisTypes"])
                    {
                        int code = Convert.ToInt32(c);
                        chassisTypes.Add(code);
                        if (laptopCodes.Contains(code)) isLaptop = true;
                    }
                }

                string manufacturer = GetWmiStr(cs, "Manufacturer", "OEM");
                string model = GetWmiStr(cs, "Model", "PC");
                string sku = GetWmiStr(cs, "SystemSKUNumber", GetWmiStr(csProd, "Version", "N/A"));
                string serial = GetWmiStr(bios, "SerialNumber", GetWmiStr(csProd, "IdentifyingNumber", "N/A"));
                string uuid = GetWmiStr(csProd, "UUID", "N/A");

                result["chassis"] = new Dictionary<string, object>
                {
                    { "isLaptop", isLaptop },
                    { "deviceType", isLaptop ? "Laptop / Notebook" : "Desktop / Torre" },
                    { "chassisTypes", chassisTypes },
                    { "manufacturer", manufacturer },
                    { "model", model },
                    { "serialNumber", serial },
                    { "sku", sku },
                    { "uuid", uuid }
                };
                if (cs.Count == 0) throw new InvalidOperationException("Windows no devolvió la identidad del equipo. Comprueba el servicio WMI y vuelve a intentar.");
                ReportReadProgress("hardware", 1, 8, "Identidad y chasis · 1/8");

                var board = QueryFirstWmi("root\\CIMV2", "SELECT Manufacturer, Product, Version, SerialNumber FROM Win32_BaseBoard");
                string secureBoot = "No Soportado / Legacy";
                string bootMode = "Legacy BIOS";
                try
                {
                    using (var sbKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State"))
                    {
                        if (sbKey != null)
                        {
                            bootMode = "UEFI";
                            object sbVal = sbKey.GetValue("UEFISecureBootEnabled");
                            secureBoot = (sbVal != null && Convert.ToInt32(sbVal) == 1) ? "Activo (Habilitado)" : "Desactivado";
                        }
                    }
                }
                catch { }
                string secureBootCerts = ReadSecureBootCerts(secureBoot.StartsWith("Activo"));

                string tpmVersion = "No Detectado";
                try
                {
                    var tpmWmi = tpmRead.GetAwaiter().GetResult();
                    if (tpmWmi.ContainsKey("SpecVersion"))
                    {
                        tpmVersion = "TPM " + Convert.ToString(tpmWmi["SpecVersion"]).Split(',')[0].Trim() + " (Listo)";
                    }
                    else
                    {
                        using (var tpmKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\TPM\WMI"))
                        {
                            if (tpmKey != null) tpmVersion = "TPM 2.0 (Hardware Activo)";
                        }
                    }
                }
                catch { }

                result["motherboard"] = new Dictionary<string, object>
                {
                    { "manufacturer", GetWmiStr(board, "Manufacturer", manufacturer) },
                    { "product", GetWmiStr(board, "Product", model) },
                    { "version", GetWmiStr(board, "Version", "1.0") },
                    { "serialNumber", GetWmiStr(board, "SerialNumber", "N/A") },
                    { "biosVendor", GetWmiStr(bios, "Manufacturer", "OEM") },
                    { "biosVersion", GetWmiStr(bios, "SMBIOSBIOSVersion", "N/A") },
                    { "biosDate", FormatWmiDate(GetWmiStr(bios, "ReleaseDate", "")) },
                    { "bootMode", bootMode },
                    { "secureBoot", secureBoot },
                    { "secureBootCerts", secureBootCerts },
                    { "tpmVersion", tpmVersion }
                };

                var cpu = cpuRead.GetAwaiter().GetResult();
                if (cpu.Count == 0) throw new InvalidOperationException("No se pudo leer el procesador mediante WMI. Comprueba el servicio WMI y vuelve a intentar.");
                ReportReadProgress("hardware", 2, 8, "Placa base y seguridad · 2/8");
                result["cpu"] = new Dictionary<string, object>
                {
                    { "name", GetWmiStr(cpu, "Name", "CPU").Trim() },
                    { "architecture", ProcessorArchitectureName(GetWmiInt(cpu, "Architecture", -1)) },
                    { "socket", GetWmiStr(cpu, "SocketDesignation", "BGA/Socket") },
                    { "physicalCores", GetWmiInt(cpu, "NumberOfCores", Environment.ProcessorCount / 2) },
                    { "logicalThreads", GetWmiInt(cpu, "NumberOfLogicalProcessors", Environment.ProcessorCount) },
                    { "baseClockMhz", GetWmiInt(cpu, "MaxClockSpeed", 0) },
                    { "currentClockMhz", GetWmiInt(cpu, "CurrentClockSpeed", 0) },
                    { "l2CacheKb", GetWmiInt(cpu, "L2CacheSize", 0) },
                    { "l3CacheKb", GetWmiInt(cpu, "L3CacheSize", 0) },
                    { "virtualizationEnabled", GetWmiBool(cpu, "VirtualizationFirmwareEnabled", true) },
                    { "loadPercent", GetWmiInt(cpu, "LoadPercentage", -1) }
                };

                var memArrays = QueryAllWmi("root\\CIMV2", "SELECT MemoryDevices, Use FROM Win32_PhysicalMemoryArray");
                var memArray = memArrays.FirstOrDefault(a => GetWmiInt(a, "Use", 0) == 3) ?? (memArrays.Count > 0 ? memArrays[0] : new Dictionary<string, object>());
                ReportReadProgress("hardware", 3, 8, "Procesador · 3/8");
                var sticks = QueryAllWmi("root\\CIMV2", "SELECT DeviceLocator, BankLabel, Capacity, ConfiguredClockSpeed, Speed, SMBIOSMemoryType, FormFactor, Manufacturer, PartNumber, SerialNumber, ConfiguredVoltage FROM Win32_PhysicalMemory");
                bool allSoldered = sticks.Count > 0 && sticks.All(st => IsSolderedFormFactor(GetWmiInt(st, "FormFactor", 0)));
                int reportedDevices = GetWmiInt(memArray, "MemoryDevices", sticks.Count);
                int totalSlots = allSoldered ? sticks.Count : Math.Max(reportedDevices, sticks.Count);

                var slotsList = new List<Dictionary<string, object>>();
                int idx = 1;
                foreach (var st in sticks)
                {
                    long capBytes = GetWmiLong(st, "Capacity", 0);
                    double capGb = Math.Round(capBytes / (1024.0 * 1024.0 * 1024.0), 2);
                    int speed = GetWmiInt(st, "ConfiguredClockSpeed", GetWmiInt(st, "Speed", 0));
                    int typeCode = GetWmiInt(st, "SMBIOSMemoryType", 0);
                    string mType = FormatSmbiosMemoryType(typeCode);

                    slotsList.Add(new Dictionary<string, object>
                    {
                        { "slotName", GetWmiStr(st, "DeviceLocator", "DIMM " + idx) },
                        { "bankLabel", GetWmiStr(st, "BankLabel", "BANK " + (idx - 1)) },
                        { "occupied", true },
                        { "soldered", IsSolderedFormFactor(GetWmiInt(st, "FormFactor", 0)) },
                        { "capacityGb", capGb },
                        { "speedMhz", speed },
                        { "memType", mType },
                        { "manufacturer", GetWmiStr(st, "Manufacturer", "OEM").Trim() },
                        { "partNumber", GetWmiStr(st, "PartNumber", "N/A").Trim() },
                        { "serialNumber", GetWmiStr(st, "SerialNumber", "N/A").Trim() },
                        { "voltageMv", GetWmiInt(st, "ConfiguredVoltage", 0) }
                    });
                    idx++;
                }

                while (slotsList.Count < totalSlots)
                {
                    int emptyIdx = slotsList.Count + 1;
                    slotsList.Add(new Dictionary<string, object>
                    {
                        { "slotName", "Slot DIMM #" + emptyIdx },
                        { "bankLabel", "Disponible" },
                        { "occupied", false },
                        { "capacityGb", 0 },
                        { "speedMhz", 0 },
                        { "memType", "Vacío" },
                        { "manufacturer", "-" },
                        { "partNumber", "-" },
                        { "serialNumber", "-" },
                        { "voltageMv", 0 }
                    });
                }

                var osInfo = QueryFirstWmi("root\\CIMV2", "SELECT Caption, BuildNumber, InstallDate, LastBootUpTime, TotalVisibleMemorySize, FreePhysicalMemory FROM Win32_OperatingSystem");
                double totalRamGb = Math.Round(GetWmiLong(osInfo, "TotalVisibleMemorySize", 0) / (1024.0 * 1024.0), 2);
                double freeRamGb = Math.Round(GetWmiLong(osInfo, "FreePhysicalMemory", 0) / (1024.0 * 1024.0), 2);
                double usedRamGb = Math.Round(totalRamGb - freeRamGb, 2);
                int ramPct = totalRamGb > 0 ? (int)Math.Round((usedRamGb / totalRamGb) * 100.0) : 0;
                string channelMode = FormatChannelMode(sticks.Count, allSoldered);

                result["memory"] = new Dictionary<string, object>
                {
                    { "totalGb", totalRamGb },
                    { "usedGb", usedRamGb },
                    { "availableGb", freeRamGb },
                    { "usagePercent", ramPct },
                    { "speedMhz", slotsList.Count > 0 ? slotsList[0]["speedMhz"] : 0 },
                    { "memoryType", slotsList.Count > 0 ? slotsList[0]["memType"] : "Sin especificar" },
                    { "channelMode", channelMode },
                    { "totalSlots", totalSlots },
                    { "occupiedSlots", sticks.Count },
                    { "slots", slotsList }
                };

                double freeCGb = 0;
                ReportReadProgress("hardware", 4, 8, "Memoria y sistema · 4/8");
                try
                {
                    DriveInfo cDrive = new DriveInfo(Path.GetPathRoot(Environment.SystemDirectory));
                    if (cDrive.IsReady)
                    {
                        freeCGb = Math.Round(cDrive.AvailableFreeSpace / 1073741824.0, 2);
                        result["systemVolume"] = new Dictionary<string, object> {
                            { "name", cDrive.Name.TrimEnd('\\') }, { "sizeGb", Math.Round(cDrive.TotalSize / 1073741824.0, 2) }, { "freeGb", freeCGb }
                        };
                    }
                }
                catch { }

                var storageList = new List<Dictionary<string, object>>();
                var msftDisks = diskRead.GetAwaiter().GetResult();
                var systemDisk = systemDiskRead.GetAwaiter().GetResult();
                string systemDiskId = systemDisk.Count > 0 ? GetWmiStr(systemDisk[0], "DiskNumber", "") : "";
                if (msftDisks.Count > 0)
                {
                    foreach (var md in msftDisks)
                    {
                        // Windows' own enumerations; an unreported value stays unknown instead of becoming "SSD"/"NVMe".
                        int mType = GetWmiInt(md, "MediaType", 0);
                        int bType = GetWmiInt(md, "BusType", 0);
                        int hStat = GetWmiInt(md, "HealthStatus", 5);
                        string mediaStr = mType == 4 ? "SSD" : mType == 3 ? "HDD" : mType == 5 ? "SCM" : "Sin especificar";
                        string busStr = bType == 17 ? "NVMe" : bType == 11 ? "SATA" : bType == 7 ? "USB" : bType == 8 ? "RAID" : bType == 10 ? "SAS" : bType == 3 ? "ATA" : bType == 12 ? "SD" : bType == 15 ? "Virtual" : bType == 16 ? "Espacios de almacenamiento" : bType == 19 ? "UFS" : "Otro (" + bType + ")";
                        string healthStr = hStat == 0 ? "Correcto" : hStat == 1 ? "Advertencia" : hStat == 2 ? "Con fallos" : "Desconocido";
                        bool isSystem = systemDiskId.Length > 0 && GetWmiStr(md, "DeviceId", "") == systemDiskId;

                        storageList.Add(new Dictionary<string, object>
                        {
                            { "friendlyName", GetWmiStr(md, "FriendlyName", "Disco") },
                            { "serialNumber", GetWmiStr(md, "SerialNumber", "N/A").Trim() },
                            { "mediaType", mediaStr },
                            { "busType", busStr },
                            { "isSystemDisk", isSystem },
                            { "partitionStyle", bootMode == "UEFI" ? "GPT" : "MBR" },
                            { "sizeGb", Math.Round(GetWmiLong(md, "Size", 0) / (1024.0 * 1024.0 * 1024.0), 2) },
                            { "freeGb", isSystem ? (object)freeCGb : "—" },
                            { "healthStatus", healthStr },
                            { "healthPercent", "—" }
                        });
                    }
                    // The Windows disk is listed first: the dashboard shows it as the main unit.
                    storageList = storageList.OrderBy(d => GetBool(d, "isSystemDisk") ? 0 : 1).ToList();
                }
                else
                {
                    var winDisks = QueryAllWmi("root\\CIMV2", "SELECT Model, SerialNumber, InterfaceType, Size, Status FROM Win32_DiskDrive");
                    foreach (var wd in winDisks)
                    {
                        storageList.Add(new Dictionary<string, object>
                        {
                            { "friendlyName", GetWmiStr(wd, "Model", "Disco") },
                            { "serialNumber", GetWmiStr(wd, "SerialNumber", "N/A").Trim() },
                            { "mediaType", "Sin especificar" },
                            { "busType", GetWmiStr(wd, "InterfaceType", "Sin especificar") },
                            { "partitionStyle", bootMode == "UEFI" ? "GPT" : "MBR" },
                            { "sizeGb", Math.Round(GetWmiLong(wd, "Size", 0) / (1024.0 * 1024.0 * 1024.0), 2) },
                            { "freeGb", freeCGb },
                            { "healthStatus", GetWmiStr(wd, "Status", "Desconocido") },
                            { "healthPercent", "—" }
                        });
                    }
                }
                result["storage"] = storageList;
                ReportReadProgress("hardware", 5, 8, "Almacenamiento · 5/8");

                result["gpus"] = ReadGpus();
                ReportReadProgress("hardware", 6, 8, "Gráficos · 6/8");

                var batteryData = new Dictionary<string, object>
                {
                    { "present", false },
                    { "status", "No Aplica (PC de Escritorio)" },
                    { "chargePercent", 100 },
                    { "designedCapacityMwh", 0 },
                    { "fullChargedCapacityMwh", 0 },
                    { "wearLevelPercent", 0.0 },
                    { "healthPercent", 100.0 },
                    { "chemistry", "N/A" },
                    { "dischargeRateMw", 0 }
                };

                if (batWin32.Count > 0)
                {
                    var bStatic = QueryFirstWmi("root\\WMI", "SELECT DesignedCapacity FROM BatteryStaticData");
                    var bFull = QueryFirstWmi("root\\WMI", "SELECT FullChargedCapacity FROM BatteryFullChargedCapacity");
                    var bStat = QueryFirstWmi("root\\WMI", "SELECT DischargeRate, ChargeRate FROM BatteryStatus");

                    long designed = GetWmiLong(bStatic, "DesignedCapacity", 45000);
                    if (designed <= 0) designed = 45000;
                    long fullCharged = GetWmiLong(bFull, "FullChargedCapacity", designed);
                    if (fullCharged <= 0) fullCharged = designed;
                    long rateMw = GetWmiLong(bStat, "DischargeRate", GetWmiLong(bStat, "ChargeRate", 0));

                    double wearPct = Math.Max(0.0, Math.Round((1.0 - ((double)fullCharged / (double)designed)) * 100.0, 2));
                    double healthPct = Math.Round(100.0 - wearPct, 2);

                    batteryData["present"] = true;
                    batteryData["status"] = GetWmiInt(batWin32, "BatteryStatus", 2) == 2 ? "Conectado a CA (Cargando / Enchufado)" : "En Batería (Descargando)";
                    batteryData["chargePercent"] = GetWmiInt(batWin32, "EstimatedChargeRemaining", 100);
                    batteryData["designedCapacityMwh"] = designed;
                    batteryData["fullChargedCapacityMwh"] = fullCharged;
                    batteryData["wearLevelPercent"] = wearPct;
                    batteryData["healthPercent"] = healthPct;
                    batteryData["chemistry"] = "Li-Ion / Li-Polymer";
                    batteryData["dischargeRateMw"] = rateMw;
                }
                batteryData["powerPlan"] = planRead.GetAwaiter().GetResult();
                result["battery"] = batteryData;
                ReportReadProgress("hardware", 7, 8, "Batería · 7/8");

                string displayVer = "23H2/24H2";
                string partialKey = "OEM Digital License";
                try
                {
                    using (var cvKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
                    {
                        if (cvKey != null)
                            displayVer = Convert.ToString(cvKey.GetValue("DisplayVersion") ?? cvKey.GetValue("ReleaseId") ?? "24H2");
                    }
                    using (var spKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform"))
                    {
                        if (spKey != null)
                        {
                            string rawKey = Convert.ToString(spKey.GetValue("BackupProductKeyDefault") ?? "");
                            if (rawKey.Length >= 5)
                                partialKey = "XXXXX-XXXXX-XXXXX-XXXXX-" + rawKey.Substring(rawKey.Length - 5);
                        }
                    }
                }
                catch { }

                string uptimeStr = "Sin datos";
                try
                {
                    DateTime boot = ManagementDateTimeConverter.ToDateTime(GetWmiStr(osInfo, "LastBootUpTime", ""));
                    TimeSpan upSpan = DateTime.UtcNow - boot.ToUniversalTime();
                    if (upSpan >= TimeSpan.Zero) uptimeStr = upSpan.Days + "d " + upSpan.Hours + "h " + upSpan.Minutes + "m";
                }
                catch (ArgumentException) { }

                var netAdapters = new List<Dictionary<string, object>>();
                try
                {
                    foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                    {
                        if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                        if (ni.OperationalStatus != OperationalStatus.Up && netAdapters.Count >= 3) continue;

                        string ipv4 = "Sin IPv4";
                        foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                        {
                            if (ua.Address.AddressFamily == AddressFamily.InterNetwork)
                            {
                                ipv4 = ua.Address.ToString();
                                break;
                            }
                        }
                        string mac = string.Join("-", ni.GetPhysicalAddress().GetAddressBytes().Select(b => b.ToString("X2")));
                        long mbps = ni.Speed > 0 ? ni.Speed / 1000000 : 0;
                        string speedStr = mbps >= 1000 ? (mbps / 1000.0).ToString("0.#") + " Gbps" : mbps + " Mbps";

                        netAdapters.Add(new Dictionary<string, object>
                        {
                            { "name", ni.Name },
                            { "description", ni.Description },
                            { "macAddress", string.IsNullOrEmpty(mac) ? "N/A" : mac },
                            { "linkSpeed", speedStr },
                            { "ipv4", ipv4 },
                            { "status", ni.OperationalStatus.ToString() }
                        });
                    }
                }
                catch { }

                result["osNetwork"] = new Dictionary<string, object>
                {
                    { "caption", GetWmiStr(osInfo, "Caption", "No detectado") },
                    { "displayVersion", displayVer },
                    { "buildNumber", GetWmiStr(osInfo, "BuildNumber", Convert.ToString(Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber", "No detectado"))) },
                    { "installDate", FormatWmiDate(GetWmiStr(osInfo, "InstallDate", "")) },
                    { "uptime", uptimeStr },
                    { "partialProductKey", partialKey },
                    { "adapters", netAdapters }
                };

                result["capabilities"] = BuildCapabilities(result);
                ReportReadProgress("hardware", 8, 8, "Red e inventario completados · 8/8");
                return result;
            });

            sw.Stop();
            report["scannedAt"] = DateTime.Now.ToString("HH:mm:ss") + " (" + sw.ElapsedMilliseconds + " ms)";
            _hardware = report;
            if (_activeTab == "hardware" && !_operations.Any(op => !op.Finished)) SetStatus("Auditoría de hardware completada", "Listo");

            var chassisDict = GetDict(_hardware, "chassis");
            if (_deviceBadgeText != null)
            {
                _deviceBadgeText.Text = FormatChassisHeader(chassisDict);
                _deviceBadgeText.ToolTip = _deviceBadgeText.Text;
            }
            AppendLog("Auditoría WMI nativa completada en " + sw.ElapsedMilliseconds + " ms.", "WMI-NATIVE");

        }

        private Task RefreshTweaksStateNativeAsync()
        {
            return RunReadAsync("tweaks", "Estado de optimizaciones", RefreshTweaksStateCoreAsync);
        }

        private Task RefreshTweaksAfterChangeAsync()
        {
            _tweakReadInvalidated = true;
            return RefreshTweaksStateNativeAsync();
        }

        private async Task RefreshTweaksStateCoreAsync()
        {
            if (_hardware == null)
            {
                await RefreshHardwareNativeAsync();
                if (_hardware == null) throw new InvalidOperationException("Primero debe completarse la identificación del equipo para seleccionar optimizaciones compatibles.");
            }
            // All callers share one task. Only the dispatcher invalidates or publishes a pass,
            // so a write during a scan forces a new pass before any caller resumes.
            while (true)
            {
                _tweakReadInvalidated = false;
                var map = new Dictionary<string, bool>();
                var partial = new HashSet<string>();
                try
                {
                    await Task.Run(() => WithPowercfgPass(() => ReadTweaksStatePass(map, partial)));
                }
                catch
                {
                    if (_tweakReadInvalidated) continue;
                    throw;
                }
                if (_tweakReadInvalidated) continue;
                _tweakStates = map;
                _tweakPartial = partial;
                return;
            }
        }

        private bool ReadTweaksStatePass(Dictionary<string, bool> map, HashSet<string> partial)
        {
            Func<string> activeScheme = () => ReadPowercfg("/getactivescheme"); // once per pass, only if a tweak needs it
            foreach (var t in _tweaks)
            {
                string id = GetStr(t, "id");
                if (string.IsNullOrEmpty(id)) continue;
                if (IsPreference(t)) { map[id] = PreferenceOn(t, activeScheme); continue; }
                bool full = IsTweakActive(t, activeScheme);
                map[id] = full || IsTweakTouched(t, activeScheme);
                if (map[id] && !full) partial.Add(id);
            }
            return true;
        }

        private Task RefreshInstalledAppsNativeAsync()
        {
            return RunReadAsync("apps", "Inventario de aplicaciones", RefreshInstalledAppsCoreAsync);
        }

        internal static string TryResolveAccountSid(string accountName)
        {
            if (string.IsNullOrWhiteSpace(accountName)) return null;
            try
            {
                var nt = new NTAccount(accountName);
                var sid = (SecurityIdentifier)nt.Translate(typeof(SecurityIdentifier));
                return sid != null ? sid.Value : null;
            }
            catch { return null; }
        }

        // When elevated under another admin account, HKCU points to that admin's hive rather than the interactive user's.
        internal static List<KeyValuePair<RegistryKey, string>> GetUserUninstallRoots(string sessionAccount, Func<string, string> sidResolver)
        {
            var roots = new List<KeyValuePair<RegistryKey, string>>();
            if (!string.IsNullOrEmpty(sessionAccount))
            {
                string sid = sidResolver != null ? sidResolver(sessionAccount) : TryResolveAccountSid(sessionAccount);
                if (!string.IsNullOrEmpty(sid))
                {
                    roots.Add(new KeyValuePair<RegistryKey, string>(Registry.Users, sid + @"\Software\Microsoft\Windows\CurrentVersion\Uninstall"));
                    roots.Add(new KeyValuePair<RegistryKey, string>(Registry.Users, sid + @"\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"));
                }
                return roots;
            }
            roots.Add(new KeyValuePair<RegistryKey, string>(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Uninstall"));
            roots.Add(new KeyValuePair<RegistryKey, string>(Registry.CurrentUser, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"));
            return roots;
        }

        internal static List<KeyValuePair<RegistryKey, string>> GetUserAppModelRoots(string sessionAccount, Func<string, string> sidResolver)
        {
            var roots = new List<KeyValuePair<RegistryKey, string>>();
            const string relPath = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
            if (!string.IsNullOrEmpty(sessionAccount))
            {
                string sid = sidResolver != null ? sidResolver(sessionAccount) : TryResolveAccountSid(sessionAccount);
                if (!string.IsNullOrEmpty(sid))
                    roots.Add(new KeyValuePair<RegistryKey, string>(Registry.Users, sid + @"\" + relPath));
                return roots;
            }
            roots.Add(new KeyValuePair<RegistryKey, string>(Registry.CurrentUser, relPath));
            return roots;
        }

        private static void CollectAppxRegistryEntries(RegistryKey hive, string subKey, List<KeyValuePair<string, string>> entries)
        {
            try
            {
                using (var baseKey = hive.OpenSubKey(subKey))
                {
                    if (baseKey == null) return;
                    foreach (string fullName in baseKey.GetSubKeyNames())
                    {
                        Match m = Regex.Match(fullName, @"^(.+?)_(\d+\.\d+\.\d+\.\d+)_[^_]+_[^_]*_[^_]+$");
                        if (m.Success)
                        {
                            entries.Add(new KeyValuePair<string, string>(m.Groups[1].Value, m.Groups[2].Value));
                        }
                    }
                }
            }
            catch { }
        }

        internal static bool AppAppxMatches(Dictionary<string, object> app, string packageName)
        {
            object raw;
            string pattern = app.TryGetValue("detectAppx", out raw) && raw != null ? Convert.ToString(raw) : "";
            if (pattern.Length == 0 || string.IsNullOrEmpty(packageName)) return false;
            return Regex.IsMatch(packageName, pattern, RegexOptions.IgnoreCase);
        }

        private static string DictStr(Dictionary<string, object> d, string k)
        {
            object v;
            return d != null && d.TryGetValue(k, out v) && v != null ? Convert.ToString(v) : "";
        }

        internal static bool DetectRegistryApp(Dictionary<string, object> app, out string version, Func<string, string, string, string> reader = null)
        {
            version = "";
            string key = DictStr(app, "detectRegKey");
            string valName = DictStr(app, "detectRegValue");
            string matchPattern = DictStr(app, "detectRegMatch");
            if (key.Length == 0 || valName.Length == 0) return false;
            string hive = DictStr(app, "detectRegHive");
            if (hive.Length == 0) hive = "HKLM";
            string verValName = DictStr(app, "detectVersionValue");

            string actual = null;
            string verActual = null;
            if (reader != null)
            {
                actual = reader(hive, key, valName);
                if (verValName.Length > 0) verActual = reader(hive, key, verValName);
            }
            else
            {
                RegistryHive h = string.Equals(hive, "HKCU", StringComparison.OrdinalIgnoreCase) ? RegistryHive.CurrentUser : RegistryHive.LocalMachine;
                foreach (RegistryView view in new[] { RegistryView.Registry64, RegistryView.Default })
                {
                    try
                    {
                        using (RegistryKey baseKey = RegistryKey.OpenBaseKey(h, view))
                        using (RegistryKey rk = baseKey.OpenSubKey(key))
                        {
                            if (rk != null)
                            {
                                object v = rk.GetValue(valName);
                                if (v != null)
                                {
                                    actual = Convert.ToString(v);
                                    if (verValName.Length > 0)
                                    {
                                        object vv = rk.GetValue(verValName);
                                        if (vv != null) verActual = Convert.ToString(vv);
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    catch { }
                }
            }
            if (string.IsNullOrEmpty(actual)) return false;
            if (matchPattern.Length > 0 && !Regex.IsMatch(actual, matchPattern, RegexOptions.IgnoreCase)) return false;
            version = !string.IsNullOrEmpty(verActual) ? verActual : actual;
            return true;
        }

        internal static List<string> InteractiveCommandDirs(string machinePath, string userPath, string profile, IDictionary<string, string> machine)
        {
            var variables = new Dictionary<string, string>(machine, StringComparer.OrdinalIgnoreCase);
            foreach (string key in new[] { "USERPROFILE", "LOCALAPPDATA", "APPDATA", "PATH" }) variables.Remove(key);
            Func<string, string> expand = raw => Regex.Replace(raw ?? "", "%([^%]+)%", match =>
            {
                string value;
                return variables.TryGetValue(match.Groups[1].Value, out value) ? value : match.Value;
            });
            profile = expand(profile);
            if (!string.IsNullOrWhiteSpace(profile) && !profile.Contains("%"))
            {
                variables["USERPROFILE"] = profile;
                variables["LOCALAPPDATA"] = Path.Combine(profile, @"AppData\Local");
                variables["APPDATA"] = Path.Combine(profile, @"AppData\Roaming");
            }
            return ((machinePath ?? "") + ";" + (userPath ?? "")).Split(';')
                .Select(part => expand(expand(part.Trim().Trim('"'))))
                .Where(dir => !string.IsNullOrWhiteSpace(dir) && !dir.Contains("%") && Path.IsPathRooted(dir))
                .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }

        private static string RawPathValue(RegistryKey key, string name)
        {
            return key == null ? null : key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
        }

        internal static List<string> GetCommandSearchDirs(string sessionAccount)
        {
            if (sessionAccount != null)
            {
                string sid = TryResolveAccountSid(sessionAccount);
                string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                var machine = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    { "SystemRoot", windows }, { "SystemDrive", Path.GetPathRoot(windows).TrimEnd('\\') },
                    { "ProgramFiles", Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) },
                    { "ProgramFiles(x86)", Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) }
                };
                using (var env = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"))
                using (var user = string.IsNullOrEmpty(sid) ? null : Registry.Users.OpenSubKey(sid + @"\Environment"))
                using (var account = string.IsNullOrEmpty(sid) ? null : Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + sid))
                {
                    if (env != null) foreach (string key in env.GetValueNames()) machine[key] = RawPathValue(env, key) ?? "";
                    return InteractiveCommandDirs(RawPathValue(env, "Path"), RawPathValue(user, "Path"), RawPathValue(account, "ProfileImagePath"), machine);
                }
            }
            var dirs = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Action<string> addDir = raw =>
            {
                if (string.IsNullOrWhiteSpace(raw)) return;
                string expanded = Environment.ExpandEnvironmentVariables(raw.Trim().Trim('"'));
                if (expanded.Length > 0 && seen.Add(expanded)) dirs.Add(expanded);
            };
            var targets = new[] { EnvironmentVariableTarget.Process, EnvironmentVariableTarget.Machine, EnvironmentVariableTarget.User };
            foreach (var target in targets)
            {
                string pathEnv = Environment.GetEnvironmentVariable("PATH", target) ?? "";
                foreach (string part in pathEnv.Split(';')) addDir(part);
            }
            string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrEmpty(localApp))
            {
                addDir(Path.Combine(localApp, @"Microsoft\WinGet\Links"));
                addDir(Path.Combine(localApp, @"agy\bin"));
            }
            if (!string.IsNullOrEmpty(appData)) addDir(Path.Combine(appData, "npm"));
            if (!string.IsNullOrEmpty(profile)) addDir(Path.Combine(profile, @".local\bin"));
            return dirs;
        }

        internal static string DetectCommandInDirs(string commandName, IEnumerable<string> dirs)
        {
            if (string.IsNullOrWhiteSpace(commandName) || dirs == null) return null;
            string[] exts = new[] { ".exe", ".cmd", ".ps1", ".bat" };
            foreach (string dir in dirs)
            {
                if (string.IsNullOrWhiteSpace(dir)) continue;
                try
                {
                    if (!Directory.Exists(dir)) continue;
                    foreach (string ext in exts)
                    {
                        string candidate = Path.Combine(dir, commandName + ext);
                        if (File.Exists(candidate)) return candidate;
                    }
                }
                catch { }
            }
            return null;
        }

        internal static int RemoveInstalledFromSelection(HashSet<string> selectedApps, Dictionary<string, Dictionary<string, object>> installedApps)
        {
            return RemoveInstalledFromSelection(selectedApps, installedApps, null);
        }

        internal static int RemoveInstalledFromSelection(HashSet<string> selectedApps, Dictionary<string, Dictionary<string, object>> installedApps, Dictionary<string, Dictionary<string, object>> previousInstalledApps)
        {
            List<string> removed;
            return RemoveInstalledFromSelection(selectedApps, installedApps, previousInstalledApps, out removed);
        }

        internal static int RemoveInstalledFromSelection(HashSet<string> selectedApps, Dictionary<string, Dictionary<string, object>> installedApps, Dictionary<string, Dictionary<string, object>> previousInstalledApps, out List<string> removedIds)
        {
            removedIds = new List<string>();
            if (selectedApps == null || installedApps == null) return 0;
            foreach (var entry in installedApps)
            {
                object raw;
                bool isNowInstalled = entry.Value != null && entry.Value.TryGetValue("installed", out raw) && raw is bool && (bool)raw;
                if (!isNowInstalled) continue;
                bool wasAlreadyInstalled = false;
                if (previousInstalledApps != null)
                {
                    Dictionary<string, object> prevEntry;
                    object prevRaw;
                    if (previousInstalledApps.TryGetValue(entry.Key, out prevEntry) && prevEntry != null && prevEntry.TryGetValue("installed", out prevRaw) && prevRaw is bool && (bool)prevRaw)
                        wasAlreadyInstalled = true;
                }
                if (wasAlreadyInstalled) continue;
                if (selectedApps.Remove(entry.Key)) removedIds.Add(entry.Key);
            }
            return removedIds.Count;
        }

        private void SyncAppSelectionVisuals(IEnumerable<string> uncheckedIds)
        {
            if (uncheckedIds != null)
            {
                foreach (string id in uncheckedIds)
                {
                    CheckBox chk;
                    if (_appCheckboxes.TryGetValue(id, out chk) && chk != null)
                        chk.IsChecked = false;
                    Border card;
                    if (_appCards.TryGetValue(id, out card) && card != null)
                    {
                        bool isInstalled = _installedApps.ContainsKey(id) && GetBool(_installedApps[id], "installed");
                        if (isInstalled) card.BorderBrush = RiskLowText;
                        else card.SetResourceReference(Border.BorderBrushProperty, "MaterialEdge");
                    }
                }
            }
            UpdateSoftwareBatchBar();
        }

        private void UpdateSoftwareBatchBar()
        {
            int count = _selectedApps.Count;
            bool activeOp = _softwareCancel != null;
            if (_upgradeAllButton != null) _upgradeAllButton.IsEnabled = !activeOp && _sessionAccount == null;
            if (_installSelectedButton != null)
            {
                _installSelectedButton.Content = "Instalar (" + count + ")";
                _installSelectedButton.IsEnabled = !activeOp;
                _installSelectedButton.Visibility = count > 0 ? Visibility.Visible : Visibility.Collapsed;
            }
            if (_clearSoftwareSelectionButton != null)
                _clearSoftwareSelectionButton.Visibility = count > 0 && !activeOp ? Visibility.Visible : Visibility.Collapsed;
            if (_softwareBatchSummary != null)
            {
                if (activeOp)
                    _softwareBatchSummary.Text = _softwareInstallerRunning ? "Instalador en curso…" : "Descargando e instalando software…";
                else
                    _softwareBatchSummary.Text = count == 1 ? "1 aplicación seleccionada" : count + " aplicaciones seleccionadas";
            }
            if (_softwareBatchBar != null)
                _softwareBatchBar.Visibility = (count > 0 || activeOp) ? Visibility.Visible : Visibility.Collapsed;
        }

        private async Task RefreshInstalledAppsCoreAsync()
        {
            await Task.Run(() =>
            {
                var foundEntries = new List<KeyValuePair<string, string>>();
                CollectUninstallEntries(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", foundEntries);
                CollectUninstallEntries(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", foundEntries);
                var userRoots = GetUserUninstallRoots(_sessionAccount, TryResolveAccountSid);
                if (!string.IsNullOrEmpty(_sessionAccount) && userRoots.Count == 0)
                    AppendLog("No se pudo resolver el SID de la cuenta interactiva (" + _sessionAccount + "); no se inspeccionaron apps instaladas por usuario.", "warn", "Instalación");
                foreach (var userRoot in userRoots)
                    CollectUninstallEntries(userRoot.Key, userRoot.Value, foundEntries);

                var appxEntries = new List<KeyValuePair<string, string>>();
                foreach (var appModelRoot in GetUserAppModelRoots(_sessionAccount, TryResolveAccountSid))
                    CollectAppxRegistryEntries(appModelRoot.Key, appModelRoot.Value, appxEntries);
                var commandDirs = GetCommandSearchDirs(_sessionAccount);

                var appMap = new Dictionary<string, Dictionary<string, object>>();
                foreach (var a in _apps)
                {
                    string id = GetStr(a, "id");
                    string file = GetStr(a, "detectFile");
                    if (file.Length > 0)
                    {
                        bool present = File.Exists(Environment.ExpandEnvironmentVariables(file));
                        appMap[id] = new Dictionary<string, object> { { "installed", present }, { "version", present ? "Instalado" : "" } };
                        continue;
                    }
                    string regVersion;
                    if (DetectRegistryApp(a, out regVersion))
                    {
                        appMap[id] = new Dictionary<string, object> { { "installed", true }, { "version", regVersion } };
                        continue;
                    }
                    var app = a;
                    var match = foundEntries.FirstOrDefault(kv => AppNameMatches(app, kv.Key));
                    if (!string.IsNullOrEmpty(match.Key))
                    {
                        appMap[id] = new Dictionary<string, object> { { "installed", true }, { "version", match.Value } };
                        continue;
                    }
                    var appxMatch = appxEntries.FirstOrDefault(kv => AppAppxMatches(app, kv.Key));
                    if (!string.IsNullOrEmpty(appxMatch.Key))
                    {
                        appMap[id] = new Dictionary<string, object> { { "installed", true }, { "version", appxMatch.Value } };
                        continue;
                    }
                    string cmdName = GetStr(a, "detectCommand");
                    if (cmdName.Length > 0)
                    {
                        string cmdPath = DetectCommandInDirs(cmdName, commandDirs);
                        if (!string.IsNullOrEmpty(cmdPath))
                        {
                            string cmdVer = "CLI instalado";
                            try
                            {
                                if (cmdPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                                {
                                    string pv = FileVersionInfo.GetVersionInfo(cmdPath).ProductVersion;
                                    if (!string.IsNullOrWhiteSpace(pv)) cmdVer = pv.Trim();
                                }
                            }
                            catch { }
                            appMap[id] = new Dictionary<string, object> { { "installed", true }, { "version", cmdVer } };
                            continue;
                        }
                    }
                    appMap[id] = new Dictionary<string, object> { { "installed", false }, { "version", "" } };
                }
                var previousInstalled = _installedApps;
                _installedApps = appMap;
                RunOnUi(() =>
                {
                    List<string> removedIds;
                    if (RemoveInstalledFromSelection(_selectedApps, appMap, previousInstalled, out removedIds) > 0)
                        SyncAppSelectionVisuals(removedIds);
                });
            });

        }

        // Anchored patterns from the catalog: "Rust" must not take RustDesk or the Rust game for rustup.
        internal static bool AppNameMatches(Dictionary<string, object> app, string displayName)
        {
            object raw;
            string pattern = app.TryGetValue("detectPattern", out raw) && raw != null ? Convert.ToString(raw) : "";
            if (pattern.Length == 0) return false;
            return Regex.IsMatch(displayName, pattern, RegexOptions.IgnoreCase);
        }

        private Task RefreshLiveScriptsNativeAsync(bool background = false)
        {
            return RunReadAsync("monitor", "Monitor de procesos", RefreshLiveScriptsCoreAsync, background);
        }

        private async Task RefreshLiveScriptsCoreAsync()
        {
            await Task.Run(() =>
            {
                int myPid = Process.GetCurrentProcess().Id;
                var list = new List<Dictionary<string, object>>();
                var rows = QueryAllWmi(
                    "root\\CIMV2",
                    "SELECT ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, WorkingSetSize FROM Win32_Process WHERE Name='powershell.exe' OR Name='pwsh.exe' OR Name='cmd.exe' OR Name='wscript.exe' OR Name='cscript.exe' OR Name='mshta.exe'", true
                );

                foreach (var r in rows)
                {
                    int pid = GetWmiInt(r, "ProcessId", 0);
                    if (pid == myPid || pid == 0) continue;

                    double ramMb = Math.Round(GetWmiLong(r, "WorkingSetSize", 0) / (1024.0 * 1024.0), 1);
                    list.Add(new Dictionary<string, object>
                    {
                        { "pid", pid },
                        { "parentPid", GetWmiInt(r, "ParentProcessId", 0) },
                        { "name", GetWmiStr(r, "Name", "script") },
                        { "commandLine", GetWmiStr(r, "CommandLine", GetWmiStr(r, "ExecutablePath", "Activo")) },
                        { "memoryMb", ramMb },
                        { "startedAt", "En ejecución" }
                    });
                }
                string previous = string.Join("\n", _liveScripts.OrderBy(p => GetInt(p, "pid")).Select(p => GetStr(p, "pid") + "|" + GetStr(p, "name") + "|" + GetStr(p, "commandLine")));
                string current = string.Join("\n", list.OrderBy(p => GetInt(p, "pid")).Select(p => GetStr(p, "pid") + "|" + GetStr(p, "name") + "|" + GetStr(p, "commandLine")));
                _monitorProcessesChanged = previous != current;
                _liveScripts = list;
            });
            if (!_monitorProcessesChanged) UpdateMonitorProcessMemoryLabels();

        }

        private void UpdateMonitorProcessMemoryLabels()
        {
            foreach (var process in _liveScripts)
            {
                TextBlock label;
                if (_monitorProcessMemoryLabels.TryGetValue(GetInt(process, "pid"), out label))
                    label.Text = ProcessMetaText(process);
            }
        }

        private string ProcessMetaText(Dictionary<string, object> process)
        {
            return "PID " + GetStr(process, "pid") + "  ·  proceso padre " + GetStr(process, "parentPid") + "  ·  " + GetStr(process, "memoryMb") + " MB";
        }

        private Task RefreshRestorePointsNativeAsync()
        {
            return RunReadAsync("safety", "Puntos de restauración", RefreshRestorePointsCoreAsync);
        }

        private async Task RefreshRestorePointsCoreAsync()
        {
            await Task.Run(() =>
            {
                var list = new List<Dictionary<string, object>>();
                var rows = ListRestorePoints();
                foreach (var r in rows)
                {
                    list.Add(new Dictionary<string, object>
                    {
                        { "sequenceNumber", GetWmiLong(r, "SequenceNumber", 1) },
                        { "description", GetWmiStr(r, "Description", "Punto de Restauración") },
                        { "creationTime", FormatWmiDate(GetWmiStr(r, "CreationTime", "")) }
                    });
                }
                _restorePoints = list;
            });
            if (_restorePointRecord != null) await VerifyRestorePointAsync(); // the status line must not trust the list alone
        }

        // ====================================================================
        // EJECUTOR NATIVO DE TWEAKS (REGISTRO / SERVICIOS / POWERCFG SIN PS1)
        // ====================================================================
        // Fixed package identities and verified Store IDs: neither the catalog nor an OTA can expand this set.
        private static readonly Dictionary<string, string> AppxStoreIds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "Microsoft.WindowsFeedbackHub", "9NBLGGH4R32N" },
            { "Microsoft.GetHelp", "9PKDZBMV1H3T" },
            { "Microsoft.MicrosoftOfficeHub", "9WZDNCRD29V9" },
            { "Clipchamp.Clipchamp", "9P1J8S7CCWWT" },
            { "Microsoft.WindowsAlarms", "9WZDNCRFJ3PR" },
            { "MicrosoftCorporationII.QuickAssist", "9P7BP5VNWKX5" },
            { "Microsoft.WindowsSoundRecorder", "9WZDNCRFHWKN" },
            { "Microsoft.MicrosoftStickyNotes", "9NBLGGH4QGHW" },
            { "Microsoft.Todos", "9NBLGGH5R558" },
            { "Microsoft.MicrosoftSolitaireCollection", "9WZDNCRFHWD2" },
            { "Microsoft.PowerAutomateDesktop", "9NFTCH6J7FHV" },
            { "Microsoft.Windows.DevHome", "9N8MHTPHNGVV" },
            { "Microsoft.BingWeather", "9WZDNCRFJ3Q2" },
            { "Microsoft.StartExperiencesApp", "9PC1H9VN18CM" },
            { "Microsoft.BingNews", "9WZDNCRFHVFW" },
            { "Microsoft.Copilot", "9NHT9RB2F4HD" },
            { "Microsoft.BingSearch", "9NZBF4GT040C" }
        };

        internal static bool IsAllowedAppxPackage(string name)
        {
            if (string.IsNullOrEmpty(name) || !Regex.IsMatch(name, @"\A[A-Za-z0-9]+(\.[A-Za-z0-9]+)+\z")) return false;
            var denied = new[] { "Microsoft.WindowsStore", "Microsoft.DesktopAppInstaller", "Microsoft.StorePurchaseApp", "Microsoft.WindowsCalculator", "Microsoft.GamingApp", "Microsoft.SecHealthUI", "Microsoft.Windows.ShellExperienceHost", "Microsoft.Windows.StartMenuExperienceHost", "Microsoft.Windows.Photos", "Microsoft.WindowsNotepad", "Microsoft.Paint", "Microsoft.ScreenSketch", "Microsoft.WindowsTerminal" };
            var prefixes = new[] { "Microsoft.Xbox", "MicrosoftWindows.Client.", "Microsoft.UI.Xaml.", "Microsoft.VCLibs.", "Microsoft.NET.", "Microsoft.WindowsAppRuntime." };
            return !denied.Contains(name, StringComparer.OrdinalIgnoreCase) && !prefixes.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase)) && AppxStoreIds.ContainsKey(name);
        }

        private string RunAppxTool(string tool, string command)
        {
            string exe = tool == "powershell" ? Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe") : ResolveWingetExecutablePath();
            if (string.IsNullOrEmpty(exe)) throw new InvalidOperationException("WinGet no está disponible; reinstálala desde Microsoft Store o instala el Instalador de aplicaciones y reintenta.");
            string args = tool == "powershell" ? "-NoProfile -NonInteractive -EncodedCommand " + Convert.ToBase64String(Encoding.Unicode.GetBytes(command)) : command;
            int code;
            // A joint removal of many packages can take minutes; WinGet keeps its own 5-minute limit.
            string output = RunSystemToolDirect(exe, args, out code, tool == "powershell" ? 900000 : 300000);
            return tool != "powershell" && code == -1978335189 ? output : RequireSuccessfulToolResult(exe, code, output);
        }

        // APPX state known during one ExecuteTweakAsync only: the capture's joint read, then the joint removal's result.
        private Dictionary<string, Dictionary<string, object>> _appxKnown;

        private Dictionary<string, object> ReadAppxPackage(string name)
        {
            return ReadAppxPackages(new List<string> { name }, null)[name];
        }

        private static bool IsAppxState(Dictionary<string, object> state)
        {
            return state != null && state.ContainsKey("installed") && state.ContainsKey("provisioned") && state.ContainsKey("inventory");
        }

        // One PowerShell session for every package: the all-user and provisioned inventories are read once (and once
        // more after removing). Only names in "remove" are removed; with remove == null nothing is, every name is read.
        private Dictionary<string, Dictionary<string, object>> ReadAppxPackages(List<string> names, List<string> remove)
        {
            foreach (string name in names.Concat(remove ?? new List<string>()))
                if (!IsAllowedAppxPackage(name)) throw new InvalidOperationException("Paquete APPX protegido o no permitido: " + name);
            Func<IEnumerable<string>, string> list = items => "@(" + string.Join(", ", items.Select(n => "'" + n + "'")) + ")";
            string script = "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; $names = " + list(names) + "; $remove = " + list(remove ?? new List<string>()) + @";
function Get-AppxState {
    $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $all = @(Get-AppxPackage -AllUsers -PackageTypeFilter Bundle,Main -ErrorAction Stop)
    $allProvs = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop)
    $state = @{}
    foreach ($name in $names) {
        $pkgs = @($all | Where-Object { $_.Name -eq $name } | Sort-Object -Property PackageFullName -Unique)
        $provs = @($allProvs | Where-Object { $_.DisplayName -eq $name } | Sort-Object -Property PackageName -Unique)
        $currentUserInstalled = $false
        $inventory = @(
            foreach ($pkg in $pkgs) {
                'package:' + $pkg.PackageFullName
                foreach ($user in $pkg.PackageUserInformation) {
                    if ($user.InstallState -eq 'Installed') {
                        if ([string]$user.UserSecurityId -eq $sid) { $currentUserInstalled = $true }
                        'registered:' + $pkg.PackageFullName + ':' + [string]$user.UserSecurityId
                    }
                }
            }
            foreach ($prov in $provs) { 'provisioned:' + $prov.PackageName }
        )
        $state[$name] = @{ pkgs = $pkgs; provs = $provs; report = @{ currentUserInstalled = $currentUserInstalled; installed = ($pkgs.Count -gt 0); provisioned = ($provs.Count -gt 0); inventory = (($inventory | Sort-Object) -join ';') } }
    }
    $state
}
$before = Get-AppxState
$out = @{}
";
            script += remove == null ? "foreach ($name in $names) { $out[$name] = $before[$name].report }\n" : @"
foreach ($name in $names) {
    $removed = $false; $errors = @()
    if ($remove -contains $name) {
        foreach ($pkg in ($before[$name].pkgs | Sort-Object -Property IsBundle -Descending)) {
            try {
                if (@(Get-AppxPackage -Name $name -AllUsers -PackageTypeFilter Bundle,Main -ErrorAction Stop | Where-Object { $_.PackageFullName -eq $pkg.PackageFullName }).Count -gt 0) {
                    Remove-AppxPackage -Package $pkg.PackageFullName -AllUsers -ErrorAction Stop
                    $removed = $true
                }
            } catch { $errors += $_.Exception.Message }
        }
        foreach ($prov in $before[$name].provs) {
            try {
                Remove-AppxProvisionedPackage -Online -PackageName $prov.PackageName -ErrorAction Stop | Out-Null
                $removed = $true
            } catch { $errors += $_.Exception.Message }
        }
    }
    $out[$name] = @{ before = $before[$name].report; removed = $removed; error = ($errors -join '; ') }
}
try {
    $after = Get-AppxState
    foreach ($name in $names) { $out[$name].after = $after[$name].report }
} catch { foreach ($name in $names) { $out[$name].error = (@($out[$name].error, $_.Exception.Message) | Where-Object { $_ }) -join '; ' } }
";
            script += "$out | ConvertTo-Json -Compress -Depth 5\n";
            var raw = _json.Deserialize<Dictionary<string, object>>(_appxTool("powershell", script));
            var result = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);
            foreach (string name in names)
            {
                object value;
                var entry = raw != null && raw.TryGetValue(name, out value) ? value as Dictionary<string, object> : null;
                bool valid = remove == null ? IsAppxState(entry)
                    : entry != null && IsAppxState(entry.ContainsKey("before") ? entry["before"] as Dictionary<string, object> : null) && entry.ContainsKey("removed") && entry.ContainsKey("error")
                        && (!entry.ContainsKey("after") || IsAppxState(entry["after"] as Dictionary<string, object>));
                if (!valid) throw new InvalidOperationException("Windows no informó el estado del paquete " + name);
                result[name] = entry;
            }
            return result;
        }

        // The capture reads every package of the tweak in one session; if that fails, each op reads its own.
        private void LoadAppxBatch(IEnumerable<Dictionary<string, object>> ops)
        {
            _appxKnown = null;
            var names = ops.Where(o => GetStr(o, "type") == "appx_remove").Select(o => GetStr(o, "name")).Where(IsAllowedAppxPackage).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (names.Count == 0) return;
            try { _appxKnown = ReadAppxPackages(names, null); }
            catch (Exception ex) { AppendLog("La lectura conjunta de apps falló (" + ex.Message + "); se consultarán una por una.", "warn", "Optimización"); }
        }

        private Dictionary<string, object> PendingAppxCandidate(string name)
        {
            var entry = _changes.LastOrDefault();
            return entry == null ? null : ConvertToDictList(entry["restoreOps"]).FirstOrDefault(o => GetStr(o, "type") == "appx_install" && GetStr(o, "name").Equals(name, StringComparison.OrdinalIgnoreCase) && GetBool(o, "pending"));
        }

        // Removes only packages whose reinstall record is already journaled; the rest are only read (before == after).
        private Dictionary<string, Dictionary<string, object>> RemoveAppxPackages(List<string> names)
        {
            var remove = names.Where(n => PendingAppxCandidate(n) != null).ToList();
            if (remove.Count > 0) return ReadAppxPackages(names, remove);
            return ReadAppxPackages(names, null).ToDictionary(p => p.Key, p => new Dictionary<string, object> { { "before", p.Value }, { "after", p.Value }, { "removed", false }, { "error", "" } }, StringComparer.OrdinalIgnoreCase);
        }

        // The first appx_remove of a run removes every package of the tweak in one session; if that session fails,
        // each package falls back to its own session.
        private Dictionary<string, object> AppxRemovalResult(string name)
        {
            if (_appxKnown != null && _appxKnown.ContainsKey(name) && !_appxKnown[name].ContainsKey("before"))
            {
                try { _appxKnown = RemoveAppxPackages(_appxKnown.Keys.ToList()); }
                catch (Exception ex) { _appxKnown = null; AppendLog("La eliminación conjunta de apps falló (" + ex.Message + "); se intentará una por una.", "warn", "Optimización"); }
            }
            Dictionary<string, object> known;
            if (_appxKnown != null && _appxKnown.TryGetValue(name, out known) && known.ContainsKey("before")) return known;
            return RemoveAppxPackages(new List<string> { name })[name];
        }

        private static bool AppxInventoryGone(string captured, string now)
        {
            return captured.Split(';').Where(s => s.Length > 0).Except(now.Split(';')).Any();
        }

        private void FinishAppxRemoval(string name, bool? removed)
        {
            if (!Dispatcher.CheckAccess()) { Dispatcher.Invoke(new Action(() => FinishAppxRemoval(name, removed))); return; }
            // The candidate was saved before the write. Keep only confirmed removals; pending candidates let an
            // interrupted process compare its saved presence with Windows before deciding whether to reinstall.
            // null = indeterminate (final inventory unreadable): the record stays pending, neither confirmed nor dropped.
            var entry = _changes.LastOrDefault();
            if (entry == null) return;
            var restore = ConvertToDictList(entry["restoreOps"]);
            var candidate = restore.FirstOrDefault(o => GetStr(o, "type") == "appx_install" && GetStr(o, "name").Equals(name, StringComparison.OrdinalIgnoreCase) && GetBool(o, "pending"));
            if (candidate == null || removed == null) return;
            if (removed.Value) candidate["pending"] = false;
            else restore.Remove(candidate);
            entry["restoreOps"] = restore;
            SaveJournal();
        }

        private void RunAppxOperation(Dictionary<string, object> op)
        {
            string name = GetStr(op, "name"), type = GetStr(op, "type");
            if (!IsAllowedAppxPackage(name)) throw new InvalidOperationException("Paquete APPX protegido o no permitido: " + name);
            if (type == "appx_remove")
            {
                var candidate = PendingAppxCandidate(name);
                var result = AppxRemovalResult(name);
                var before = (Dictionary<string, object>)result["before"];
                var after = result.ContainsKey("after") ? (Dictionary<string, object>)result["after"] : null;
                bool present = GetBool(before, "installed") || GetBool(before, "provisioned");
                if (present && candidate == null) throw new InvalidOperationException("No se guardó la recuperación de " + name + "; no se quitó la app. Reintenta el ajuste.");
                // Confirmed only with positive evidence: the cmdlet's own marker or a captured registration now gone.
                // An unreadable final inventory keeps the record pending, so the revert re-checks Windows first.
                bool? removed = candidate == null ? false
                    : GetBool(result, "removed") || (after != null && AppxInventoryGone(GetStr(candidate, "inventory") + ";" + GetStr(before, "inventory"), GetStr(after, "inventory"))) ? true
                    : after == null ? (bool?)null : false;
                FinishAppxRemoval(name, removed);
                if (GetStr(result, "error").Length > 0) throw new InvalidOperationException(GetStr(result, "error"));
                if (after != null && (GetBool(after, "installed") || GetBool(after, "provisioned"))) throw new InvalidOperationException("Windows todavía registra o aprovisiona " + name);
                return;
            }
            if (GetBool(op, "pending"))
            {
                var now = ReadAppxPackage(name);
                if (op.ContainsKey("inventory") && !AppxInventoryGone(GetStr(op, "inventory"), GetStr(now, "inventory"))) return;
            }
            string storeId = AppxStoreIds[name];
            if (string.IsNullOrEmpty(storeId)) { AppendLog(name + ": reinstálala desde Microsoft Store (sin ID confirmado).", "warn", "Optimización"); return; }
            _appxTool("winget", "install --id \"" + storeId + "\" --source msstore --exact --silent --accept-package-agreements --accept-source-agreements --disable-interactivity");
            if (!GetBool(ReadAppxPackage(name), "currentUserInstalled")) throw new InvalidOperationException("Microsoft Store no confirmó la reinstalación de " + name + " para tu cuenta.");
        }

        private async Task ExecuteTweakAsync(Dictionary<string, object> tweak, bool apply)
        {
            string id = GetStr(tweak, "id");
            string title = GetStr(tweak, "title");
            string shortTitle = GetStr(tweak, "shortTitle");
            if (string.IsNullOrEmpty(shortTitle)) shortTitle = title;
            string opsKey = apply ? "applyOps" : "undoOps";
            var opsList = tweak.ContainsKey(opsKey) ? ConvertToDictList(tweak[opsKey]) : new List<Dictionary<string, object>>();
            // Reverting prefers the values recorded before this tweak ran; the catalog defaults are only a fallback.
            var recorded = apply ? new List<Dictionary<string, object>>() : _changes.Where(c => GetStr(c, "id") == id).ToList();
            string unmet = apply && !id.StartsWith(StartupChangePrefix) ? UnmetRequirement(tweak) : null;
            if (unmet != null) throw new InvalidOperationException("«" + shortTitle + "» no es compatible con este equipo: " + unmet + ". No se cambió nada.");
            if (apply && IsFrozen(tweak)) throw new InvalidOperationException("Ceito está en pausa: sus ajustes solo se pueden revertir. No se cambió nada.");
            if (_sessionAccount != null && (TouchesUserHive(tweak) || recorded.Any(TouchesUserHive)))
                throw new InvalidOperationException("«" + shortTitle + "» cambia ajustes de tu usuario, pero Blackwall se abrió con otra cuenta (" + WindowsIdentity.GetCurrent().Name + "): se aplicaría a esa cuenta y no a " + _sessionAccount + ". No se cambió nada.");
            var transfers = new List<Action>();
            if (recorded.Count > 0) opsList = StartServicesLast(RestoreOpsFor(recorded, out transfers));
            // Without saved values, "Revertir" writes the catalog's values: those overwrite the user's own, so
            // they are journaled like any change and can be undone with Revertir todo.
            bool journal = apply || recorded.Count == 0;
            // Reverting too: an undo may delete a plan, and only a backup can bring it back later.
            bool backupPlans = _powerPlansBackup == null && TouchesPowerPlan(tweak);
            var activity = BeginOperation((apply ? "Aplicar · " : "Revertir · ") + shortTitle, "Optimización", opsList.Count + (journal ? 1 : 0) + (backupPlans ? 1 : 0));

            if (backupPlans)
            {
                StepOperation(activity, "Guardando copia completa de tus planes de energía");
                try { await Task.Run(() => BackupPowerPlansOnce()); }
                catch (Exception ex)
                {
                    string error = "No se cambió nada: no se pudo guardar la copia de tus planes de energía (" + ex.Message + ")";
                    CompleteOperation(activity, false, shortTitle + ": " + error);
                    throw new InvalidOperationException(error);
                }
            }

            Dictionary<string, object> entry = null;
            if (journal)
            {
                StepOperation(activity, "Guardando los valores actuales para poder revertirlo");
                try
                {
                    var restoreOps = await Task.Run(() => WithPowercfgPass(() =>
                    {
                        LoadAppxBatch(opsList);
                        var captured = new List<Dictionary<string, object>>();
                        foreach (var op in opsList.ToList())
                        {
                            var before = CaptureRestoreOps(op);
                            if (before.Count == 0 && (ServiceStartName(op) != null || GetStr(op, "type") == "service_stop")) opsList.Remove(op);
                            captured.InsertRange(0, before);
                        }
                        return StartServicesLast(captured);
                    }));
                    entry = new Dictionary<string, object> { { "id", apply ? id : id + "#restablecer" }, { "title", apply ? shortTitle : "Restablecer «" + shortTitle + "» (valores del catálogo)" }, { "at", DateTime.Now.ToString("yyyy-MM-dd HH:mm") }, { "restoreOps", restoreOps } };
                    if (opsList.Count == 0) entry = null;
                    else
                    {
                        _changes.Add(entry);
                        try { SaveJournal(); }
                        catch { _changes.Remove(entry); throw; }
                    }
                }
                catch (Exception ex)
                {
                    _appxKnown = null;
                    string error = "No se cambió nada: no se pudo guardar el estado anterior (" + ex.Message + ")";
                    CompleteOperation(activity, false, shortTitle + ": " + error);
                    throw new InvalidOperationException(error);
                }
            }

            SetStatus((apply ? "Aplicando nativamente: " : "Revirtiendo nativamente: ") + title, id);

            var failures = new List<string>();
            await Task.Run(() =>
            {
                var missingServices = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    foreach (var op in opsList)
                    {
                        if (GetStr(op, "type") == "service_stop" && missingServices.Contains(GetStr(op, "name"))) continue;
                        StepOperation(activity, DescribeTweakOperation(op));
                        try
                        {
                            if (!RunTweakOperation(op))
                            {
                                string service = ServiceStartName(op);
                                missingServices.Add(service);
                                if (entry != null)
                                {
                                    var restore = (List<Dictionary<string, object>>)entry["restoreOps"];
                                    DiscardMissingService(restore, service);
                                    if (restore.Count == 0) { _changes.Remove(entry); entry = null; }
                                    SaveJournal();
                                }
                                continue;
                            }
                            LogOperation(apply ? "APLICAR" : recorded.Count > 0 ? "REVERTIR (valor guardado)" : "REVERTIR (valor de Windows)", id, op, null);
                        }
                        catch (Exception ex)
                        {
                            LogOperation(apply ? "APLICAR" : "REVERTIR", id, op, ex);
                            bool tolerated = GetBool(op, "allowFailure");
                            string reason = ex.Message.Split(new[] { (char)13, (char)10 }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? ex.GetType().Name;
                            AppendLog(DescribeTweakOperation(op) + (tolerated ? " (ya estaba hecho): " : " falló: ") + reason, tolerated ? "info" : "warn", "Optimización");
                            if (!tolerated) failures.Add(DescribeTweakOperation(op) + ": " + reason);
                        }
                    }
                }
                finally { _appxKnown = null; } // never reused by a later run
            });

            bool appxTweak = opsList.Any(o => GetStr(o, "type") == "appx_remove" || GetStr(o, "type") == "appx_install");
            string undone = "";
            if (failures.Count > 0 && apply && entry != null && !appxTweak)
            {
                // A tweak is all or nothing: what already changed goes back to the values saved a moment ago.
                StepOperation(activity, "Deshaciendo lo que ya se cambió");
                var saved = entry;
                string undoError = await Task.Run(() =>
                {
                    string first = null;
                    foreach (var op in ConvertToDictList(saved["restoreOps"]))
                    {
                        try { RunTweakOperation(op); LogOperation("DESHACER (falló a medias)", id, op, null); }
                        catch (Exception ex) { LogOperation("DESHACER (falló a medias)", id, op, ex); if (first == null) first = DescribeTweakOperation(op) + ": " + ex.Message; }
                    }
                    return first;
                });
                if (undoError == null)
                {
                    _changes.Remove(entry);
                    try { SaveJournal(); } catch (Exception ex) { AppendLog("No se pudo actualizar el registro de cambios: " + ex.Message, "warn", "Seguridad"); }
                    undone = "; se deshizo lo que ya se había cambiado";
                }
                else AppendLog(shortTitle + ": no se pudo deshacer del todo (" + undoError + "); queda en «Revertir todo»", "warn", "Optimización");
            }

            if (failures.Count > 0)
            {
                // Never report success for a change Windows rejected: re-read the real state and surface the error.
                bool active = await Task.Run(() => IsTweakActive(tweak));
                _tweakReadInvalidated = true;
                _tweakStates[id] = active;
                if (appxTweak && await Task.Run(() => IsTweakTouched(tweak)))
                {
                    _tweakStates[id] = true;
                    _tweakPartial.Add(id);
                }
                string error = failures.Count + " de " + opsList.Count + " cambios no se aplicaron (" + failures[0] + ")" + undone;
                CompleteOperation(activity, false, shortTitle + ": " + error);
                throw new InvalidOperationException(error);
            }
            if (apply && opsList.Any(o => GetStr(o, "type") == "appx_remove"))
            {
                _changes.Last(c => GetStr(c, "id") == id)["appxComplete"] = true;
                SaveJournal();
            }
            if (recorded.Count > 0)
            {
                foreach (var transfer in transfers) transfer();
                foreach (var change in recorded) _changes.Remove(change);
                try { SaveJournal(); } catch (Exception ex) { AppendLog("No se pudo actualizar el registro de cambios: " + ex.Message, "warn", "Seguridad"); }
            }
            CompleteOperation(activity, true, shortTitle + (apply ? ": aplicada" : recorded.Count > 0 ? ": valores anteriores restaurados" : ": revertida") + " (" + opsList.Count + " cambios)");
            bool nowActive = apply || (recorded.Count > 0 && await Task.Run(() => IsTweakActive(tweak)));
            _tweakReadInvalidated = true;
            _tweakStates[id] = nowActive;
            _tweakPartial.Remove(id);
            SetStatus("● " + (apply ? "Aplicado: " : "Revertido: ") + title, "Listo");
            Dispatcher.Invoke(() =>
            {
                if (_tweakCardUpdaters.ContainsKey(id))
                {
                    _tweakCardUpdaters[id](_tweakStates[id]);
                }
                else if (!IsPreference(tweak))
                {
                    RenderCurrentTab();
                }
            });
        }

        // Human-readable step: "Registro · Services\DiagTrack › Start = 4", "Energía · powercfg /setactive …".
        private string DescribeTweakOperation(Dictionary<string, object> op)
        {
            string type = GetStr(op, "type");
            string[] parts = GetStr(op, "key").Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            string key = string.Join("\\", parts.Skip(Math.Max(0, parts.Length - 2)));
            string name = GetStr(op, "name");
            if (type == "reg_dword" || type == "reg_sz") return "Registro · " + key + " › " + (name.Length == 0 ? "(predeterminado)" : name) + " = " + GetStr(op, "value");
            if (type == "reg_delete") return "Registro · borrar " + key + " › " + name;
            if (type == "reg_delete_tree") return "Registro · borrar la clave " + key;
            if (type == "reg_value") return "Registro · " + key + " › " + (name.Length == 0 ? "(predeterminado)" : name) + " = valor anterior";
            if (type == "powercfg") return "Energía · powercfg " + GetStr(op, "args");
            if (type == "service_stop") return "Servicio · detener " + name;
            if (type == "service_start") return "Servicio · iniciar " + name;
            if (type == "appx_remove") return "Quitar app preinstalada · " + name;
            if (type == "appx_install") return "Microsoft Store · reinstalar " + name;
            if (type == "appx_restore") return "Microsoft Store · solo las apps quitadas por Blackwall";
            return type;
        }

        private RegistryKey TweakHive(Dictionary<string, object> op)
        {
            switch (GetStr(op, "hive"))
            {
                case "HKLM": return Registry.LocalMachine;
                case "HKCU": return Registry.CurrentUser;
                default: throw new InvalidDataException("Raíz de registro no admitida.");
            }
        }

        // REG_DWORD is 32-bit unsigned on disk; catalog values above int.MaxValue (0x80000001...) must wrap, not become 0.
        internal static int ToRegistryDword(object value)
        {
            long raw = Convert.ToInt64(value, System.Globalization.CultureInfo.InvariantCulture);
            if (raw < int.MinValue || raw > uint.MaxValue) throw new ArgumentOutOfRangeException("value", raw, "Fuera del rango de REG_DWORD.");
            return raw > int.MaxValue ? unchecked((int)(uint)raw) : (int)raw;
        }

        private static string ServiceStartName(Dictionary<string, object> op)
        {
            if (DictStr(op, "hive") != "HKLM" || !DictStr(op, "name").Equals("Start", StringComparison.OrdinalIgnoreCase)) return null;
            var match = Regex.Match(DictStr(op, "key"), @"^SYSTEM\\CurrentControlSet\\Services\\([^\\]+)\z", RegexOptions.IgnoreCase);
            return match.Success ? match.Groups[1].Value : null;
        }

        private static bool IsServiceStartDelete(Dictionary<string, object> op)
        {
            return DictStr(op, "type") == "reg_delete" && ServiceStartName(op) != null;
        }

        internal static void DiscardMissingService(List<Dictionary<string, object>> restore, string name)
        {
            if (string.IsNullOrEmpty(name)) return;
            restore.RemoveAll(o => name.Equals(ServiceStartName(o), StringComparison.OrdinalIgnoreCase)
                || (DictStr(o, "type") == "service_start" && name.Equals(DictStr(o, "name"), StringComparison.OrdinalIgnoreCase)));
        }

        // Some keys refuse writes even to an administrator (a system-protected policy, an organisation's policy or
        // an antivirus): .NET only says "Intento de realizar una operación no válida", so name the key and the cause.
        // A write Windows accepts but does not keep (a policy, Tamper Protection or an antivirus puts it back) is a
        // failure: the value is read again and must be exactly what was written.
        private bool RunTweakOperation(Dictionary<string, object> op)
        {
            if (_sessionAccount != null && IsUserOperation(op)) throw new InvalidOperationException("Blackwall se abrió con otra cuenta.");
            try { RunTweakOperationCore(op); }
            catch (UnauthorizedAccessException ex) { throw AccessRefused(op, ex); }
            catch (System.Security.SecurityException ex) { throw AccessRefused(op, ex); }
            catch (System.ComponentModel.Win32Exception ex) { if (IsServiceMissing(ex) && ServiceStartName(op) != null) return false; throw; }
            if (OperationHolds(op) == false)
                throw new InvalidOperationException("Windows no conservó el cambio (ahora: " + CurrentValue(op) + "); puede impedirlo una directiva de la organización o un antivirus");
            return true;
        }

        // True/false for registry ops (exact data and type); null when the op has nothing to read back here.
        internal bool? OperationHolds(Dictionary<string, object> op)
        {
            string type = GetStr(op, "type");
            if (type == "reg_dword" || type == "reg_sz" || type == "reg_value")
            {
                RegistryValueKind kind;
                object data = RegistryData(op, out kind);
                return RegistryValueIs(op, data, kind);
            }
            if (type == "reg_delete")
                using (var k = TweakHive(op).OpenSubKey(GetStr(op, "key")))
                    return k == null || !k.GetValueNames().Contains(GetStr(op, "name"), StringComparer.OrdinalIgnoreCase);
            if (type == "reg_delete_tree")
                using (var k = TweakHive(op).OpenSubKey(GetStr(op, "key"))) return k == null;
            return null;
        }

        private object RegistryData(Dictionary<string, object> op, out RegistryValueKind kind)
        {
            string type = GetStr(op, "type");
            if (type == "reg_dword") { kind = RegistryValueKind.DWord; return ToRegistryDword(op["value"]); }
            if (type == "reg_sz") { kind = RegistryValueKind.String; return GetStr(op, "value"); }
            kind = (RegistryValueKind)Enum.Parse(typeof(RegistryValueKind), GetStr(op, "kind"));
            object raw = op["value"];
            return kind == RegistryValueKind.DWord ? (object)ToRegistryDword(raw)
                : kind == RegistryValueKind.QWord ? (object)Convert.ToInt64(raw, System.Globalization.CultureInfo.InvariantCulture)
                : kind == RegistryValueKind.MultiString ? (object)((IEnumerable)raw).Cast<object>().Select(v => Convert.ToString(v)).ToArray()
                : kind == RegistryValueKind.String || kind == RegistryValueKind.ExpandString ? (object)Convert.ToString(raw)
                : Convert.FromBase64String(Convert.ToString(raw));
        }

        private Exception AccessRefused(Dictionary<string, object> op, Exception inner)
        {
            return new InvalidOperationException("Windows denegó el acceso a " + GetStr(op, "hive") + "\\" + GetStr(op, "key")
                + " aun con permisos de administrador: la protege el sistema, una directiva de la organización o un antivirus", inner);
        }

        // True when the value already holds exactly this data and type: nothing to write, and no write access needed.
        private bool RegistryValueIs(Dictionary<string, object> op, object data, RegistryValueKind kind)
        {
            using (var k = TweakHive(op).OpenSubKey(GetStr(op, "key")))
            {
                if (k == null || !k.GetValueNames().Contains(GetStr(op, "name"), StringComparer.OrdinalIgnoreCase) || k.GetValueKind(GetStr(op, "name")) != kind) return false;
                object now = k.GetValue(GetStr(op, "name"), null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (now is string[] && data is string[]) return ((string[])now).SequenceEqual((string[])data);
                if (now is byte[] && data is byte[]) return ((byte[])now).SequenceEqual((byte[])data);
                return Equals(now, data);
            }
        }

        private void RunTweakOperationCore(Dictionary<string, object> op)
        {
            string type = GetStr(op, "type");
            if (type == "appx_remove" || type == "appx_install") { RunAppxOperation(op); return; }
            if (type == "appx_restore") return; // Actual reinstalls come exclusively from the saved journal.
            if (type == "reg_dword" || type == "reg_sz" || type == "reg_value")
            {
                RegistryValueKind kind;
                object data = RegistryData(op, out kind);
                string config = ServiceStartCommand(op, data, kind);
                if (config != null)
                {
                    int code;
                    string output = RunSystemToolDirect("sc.exe", config, out code, 30000);
                    if (code == 1060) throw new System.ComponentModel.Win32Exception(code);
                    if (code != 0) throw new InvalidOperationException("No se pudo configurar el servicio (" + code + "): " + output);
                    return;
                }
                if (RegistryValueIs(op, data, kind)) return;
                using (var k = TweakHive(op).CreateSubKey(GetStr(op, "key"), true))
                {
                    if (k == null) throw new InvalidOperationException("No se pudo abrir la clave " + GetStr(op, "key"));
                    k.SetValue(GetStr(op, "name"), data, kind);
                }
            }
            else if (type == "reg_delete")
            {
                if (IsServiceStartDelete(op)) throw new InvalidDataException("No se puede eliminar el valor Start de un servicio.");
                using (var probe = TweakHive(op).OpenSubKey(GetStr(op, "key")))
                    if (probe == null || !probe.GetValueNames().Contains(GetStr(op, "name"), StringComparer.OrdinalIgnoreCase)) return;
                using (var k = TweakHive(op).OpenSubKey(GetStr(op, "key"), true))
                {
                    if (k != null) k.DeleteValue(GetStr(op, "name"), false);
                }
            }
            else if (type == "reg_delete_tree")
            {
                TweakHive(op).DeleteSubKeyTree(GetStr(op, "key"), false);
            }
            else if (type == "powercfg")
            {
                string[] p = GetStr(op, "args").Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                if (p.Length == 2 && p[0].Equals("/setactive", StringComparison.OrdinalIgnoreCase) && SchemeGuidPattern.IsMatch(p[1])) ImportSchemeIfMissing(p[1]);
                _powercfg(GetStr(op, "args"));
            }
            else if (type == "service_stop")
            {
                StopServiceBestEffort(GetStr(op, "name")); // persistence comes from the Start value in the same tweak
            }
            else if (type == "service_start")
            {
                // Restoring a running service must really start it; a failure keeps the change journaled.
                StartServiceAndWait(GetStr(op, "name"));
            }
            else throw new NotSupportedException("Tipo de operación desconocido: " + type);
        }

        // Undoing an older tweak must not clobber a newer change to the same value: the newer change inherits
        // the original value (restored when it is reverted) and only untouched values are restored now.
        // The transfers are returned, not applied: the journal only changes once the revert really succeeded.
        private List<Dictionary<string, object>> RestoreOpsFor(List<Dictionary<string, object>> recorded, out List<Action> transfers)
        {
            var ops = new List<Dictionary<string, object>>();
            transfers = new List<Action>();
            foreach (var change in recorded.AsEnumerable().Reverse())
            {
                var later = _changes.Skip(_changes.IndexOf(change) + 1).Where(c => !recorded.Contains(c)).SelectMany(c => ConvertToDictList(c["restoreOps"])).ToList();
                foreach (var op in ConvertToDictList(change["restoreOps"]))
                {
                    string target = RestoreTarget(op);
                    var newer = target == null ? null : later.FirstOrDefault(o => RestoreTarget(o) == target);
                    if (newer == null) { ops.Add(op); continue; }
                    var original = op;
                    transfers.Add(() => { newer.Clear(); foreach (var pair in original) newer[pair.Key] = pair.Value; });
                }
            }
            return ops;
        }

        // A service can only start once its startup type is restored, so restarts always run last (also for
        // journals written before this ordering existed).
        private List<Dictionary<string, object>> StartServicesLast(List<Dictionary<string, object>> ops)
        {
            return ops.Where(o => GetStr(o, "type") != "service_start").Concat(ops.Where(o => GetStr(o, "type") == "service_start")).ToList();
        }

        private string RestoreTarget(Dictionary<string, object> op)
        {
            string type = GetStr(op, "type");
            if (type == "reg_value" || type == "reg_delete") return ("reg|" + GetStr(op, "hive") + "|" + GetStr(op, "key") + "|" + GetStr(op, "name")).ToLowerInvariant();
            if (type != "powercfg") return null;
            string[] p = GetStr(op, "args").ToLowerInvariant().Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            if (p.Length == 5 && (p[0] == "/setacvalueindex" || p[0] == "/setdcvalueindex")) return string.Join(" ", p.Take(4));
            if (p.Length == 2 && p[0] == "/setactive" && p[1] != "scheme_current") return "/setactive";
            if (p.Length >= 2 && p[0] == "/hibernate") return p[1] == "/size" ? "/hibernate /size" : "/hibernate";
            return null;
        }

        // What Windows has right now for everything an op touches, as ops that put it back exactly.
        // Anything that cannot be captured stops the tweak before it changes the system.
        internal List<Dictionary<string, object>> CaptureRestoreOps(Dictionary<string, object> op)
        {
            string type = GetStr(op, "type");
            var restore = new List<Dictionary<string, object>>();
            if (type == "appx_remove")
            {
                string name = GetStr(op, "name");
                if (!IsAllowedAppxPackage(name)) throw new InvalidOperationException("Paquete APPX protegido o no permitido: " + name);
                Dictionary<string, object> before;
                if (_appxKnown == null || !_appxKnown.TryGetValue(name, out before) || !IsAppxState(before)) before = ReadAppxPackage(name);
                if (GetBool(before, "installed") || GetBool(before, "provisioned"))
                    restore.Add(new Dictionary<string, object> { { "type", "appx_install" }, { "name", GetStr(op, "name") }, { "pending", true }, { "inventory", GetStr(before, "inventory") } });
            }
            else if (type == "appx_restore") { }
            else if (type == "reg_dword" || type == "reg_sz" || type == "reg_delete" || type == "reg_value")
            {
                string service = ServiceStartName(op);
                if (service != null && !ReadServiceStatus(service).HasValue) return restore;
                var previous = CaptureRegistryValue(GetStr(op, "hive"), GetStr(op, "key"), GetStr(op, "name"));
                if (!IsServiceStartDelete(previous)) restore.Add(previous);
            }
            else if (type == "service_stop")
            {
                var status = ReadServiceStatus(GetStr(op, "name"));
                if (status.HasValue && CanStopService(status.Value)) restore.Add(new Dictionary<string, object> { { "type", "service_start" }, { "name", GetStr(op, "name") } });
            }
            else if (type == "powercfg") restore.AddRange(CapturePowerState(GetStr(op, "args")));
            else if (type == "reg_delete_tree") restore.AddRange(CaptureRegistryTree(GetStr(op, "hive"), GetStr(op, "key")));
            else throw new NotSupportedException("no se puede guardar el estado previo de «" + DescribeTweakOperation(op) + "»");
            return restore;
        }

        // Every value under a key that is about to be deleted, so the whole branch can be written back.
        private List<Dictionary<string, object>> CaptureRegistryTree(string hive, string key)
        {
            var restore = new List<Dictionary<string, object>>();
            using (var k = (hive == "HKLM" ? Registry.LocalMachine : Registry.CurrentUser).OpenSubKey(key))
            {
                if (k == null) return restore;
                foreach (string name in k.GetValueNames()) restore.Add(CaptureRegistryValue(hive, key, name));
                foreach (string sub in k.GetSubKeyNames()) restore.AddRange(CaptureRegistryTree(hive, key + "\\" + sub));
                // An empty key still matters (the classic menu's InprocServer32 is one): a default value recreates it.
                if (k.ValueCount == 0 && k.SubKeyCount == 0) restore.Add(new Dictionary<string, object> { { "type", "reg_value" }, { "hive", hive }, { "key", key }, { "name", "" }, { "kind", "String" }, { "value", "" } });
            }
            return restore;
        }

        private Dictionary<string, object> CaptureRegistryValue(string hive, string key, string name)
        {
            var restore = new Dictionary<string, object> { { "type", "reg_delete" }, { "hive", hive }, { "key", key }, { "name", name } };
            using (var k = (hive == "HKLM" ? Registry.LocalMachine : Registry.CurrentUser).OpenSubKey(key))
            {
                object value = k == null ? null : k.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (value == null) return restore;
                RegistryValueKind kind = k.GetValueKind(name);
                restore["type"] = "reg_value";
                restore["kind"] = kind.ToString();
                if (kind == RegistryValueKind.DWord) restore["value"] = (long)unchecked((uint)(int)value);
                else if (kind == RegistryValueKind.QWord) restore["value"] = Convert.ToString((long)value, System.Globalization.CultureInfo.InvariantCulture);
                else if (kind == RegistryValueKind.MultiString) restore["value"] = (string[])value;
                else if (kind == RegistryValueKind.String || kind == RegistryValueKind.ExpandString) restore["value"] = (string)value;
                else if (value is byte[] && kind != RegistryValueKind.Unknown && kind != RegistryValueKind.None) restore["value"] = Convert.ToBase64String((byte[])value);
                else throw new NotSupportedException("el valor " + name + " tiene un tipo de registro que Blackwall no sabe restaurar");
            }
            return restore;
        }

        private static readonly Regex SchemeGuidPattern = new Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");

        // Read-only powercfg answers memoized for one pass (Revisar estados or the capture before applying): the
        // active plan and each /qh (AC and DC come from the same query). Null outside a pass, so nothing goes stale.
        [ThreadStatic] private static Dictionary<string, string> _powercfgPass;

        private Func<string, string> _powercfgReader = null; // null = the real powercfg.exe; the self-check injects a counter

        private string ReadPowercfg(string args)
        {
            string output;
            if (_powercfgPass != null && _powercfgPass.TryGetValue(args, out output)) return output;
            output = _powercfgReader != null ? _powercfgReader(args) : RunSystemToolDirect("powercfg.exe", args);
            if (_powercfgPass != null) _powercfgPass[args] = output;
            return output;
        }

        // Runs one read pass with the memo on; the memo is always dropped afterwards, even on failure.
        private static T WithPowercfgPass<T>(Func<T> pass)
        {
            var outer = _powercfgPass; // a nested pass gets its own memo and hands the outer one back
            _powercfgPass = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try { return pass(); }
            finally { _powercfgPass = outer; }
        }

        private string ActiveSchemeGuid()
        {
            Match match = SchemeGuidPattern.Match(ReadPowercfg("/getactivescheme"));
            if (!match.Success) throw new InvalidOperationException("powercfg no informó el plan de energía activo");
            return match.Value;
        }

        // /qh also lists hidden settings and ends each one with its current AC and DC index, in that order.
        private long ReadPowerIndex(string scheme, string subgroup, string setting, bool ac)
        {
            MatchCollection values = Regex.Matches(ReadPowercfg("/qh " + scheme + " " + subgroup + " " + setting), "0x[0-9a-fA-F]{8}");
            if (values.Count < 2) throw new InvalidOperationException("powercfg no informó el valor actual de " + setting);
            return Convert.ToInt64(values[values.Count - (ac ? 2 : 1)].Value, 16);
        }

        private static int ReadPowerDword(string name)
        {
            using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Power"))
            {
                object value = k == null ? null : k.GetValue(name);
                return value is int ? (int)value : -1;
            }
        }

        // Only the powercfg forms the catalog uses are accepted; a new form must teach this how to undo it first.
        private List<Dictionary<string, object>> CapturePowerState(string args)
        {
            string[] p = args.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            string verb = p.Length > 0 ? p[0].ToLowerInvariant() : "";
            var restore = new List<Dictionary<string, object>>();
            Action<string, bool> power = (arguments, tolerate) => restore.Add(new Dictionary<string, object> { { "type", "powercfg" }, { "args", arguments }, { "allowFailure", tolerate } });
            if (verb == "/setactive" && p.Length == 2)
            {
                if (!p[1].Equals("scheme_current", StringComparison.OrdinalIgnoreCase)) power("/setactive " + ActiveSchemeGuid(), false);
            }
            else if (verb == "/duplicatescheme" && p.Length == 3)
            {
                if (ReadPowercfg("/list").IndexOf(p[2], StringComparison.OrdinalIgnoreCase) < 0) power("/delete " + p[2], true);
            }
            else if ((verb == "/setacvalueindex" || verb == "/setdcvalueindex") && p.Length == 5)
            {
                string scheme = p[1].Equals("scheme_current", StringComparison.OrdinalIgnoreCase) ? ActiveSchemeGuid() : p[1];
                power(verb + " " + scheme + " " + p[2] + " " + p[3] + " " + ReadPowerIndex(scheme, p[2], p[3], verb == "/setacvalueindex"), false);
                power("/setactive scheme_current", false);
            }
            else if (verb == "/hibernate" && p.Length == 2)
            {
                var hibernate = HibernateRestoreOp(ReadPowerDword("HibernateEnabled"));
                if (hibernate != null) restore.Add(hibernate);
            }
            else if (verb == "/hibernate" && p.Length == 3 && p[1].Equals("/size", StringComparison.OrdinalIgnoreCase))
            {
                int size = ReadPowerDword("HiberFileSizePercent");
                if (size > 0) power("/hibernate /size " + size, true);
            }
            else if (verb == "/delete" && p.Length == 2 && _tweaks.Any(t => ConvertToDictList(t.ContainsKey("applyOps") ? t["applyOps"] : null).Any(o => GetStr(o, "args").StartsWith("/duplicatescheme ", StringComparison.OrdinalIgnoreCase) && GetStr(o, "args").EndsWith(" " + p[1], StringComparison.OrdinalIgnoreCase))))
            {
                // Only Blackwall's own copy of a built-in plan: re-applying the tweak recreates it, nothing to keep.
            }
            else throw new NotSupportedException("no se sabe guardar el estado previo de powercfg " + args);
            return restore;
        }

        // Putting hibernation back must really succeed: a failure keeps the journal entry so it can be retried.
        internal static Dictionary<string, object> HibernateRestoreOp(int enabled)
        {
            if (enabled < 0) return null;
            return new Dictionary<string, object> { { "type", "powercfg" }, { "args", "/hibernate " + (enabled == 1 ? "on" : "off") }, { "allowFailure", false } };
        }

        // ServiceController talks to the SCM directly (no WMI round trip). Fully qualified on purpose:
        // System.ServiceProcess.TimeoutException would clash with System.TimeoutException.
        // Only "not installed" counts as absent; access denied or an unreadable state stops the capture, so the
        // tweak changes nothing instead of losing the record that the service has to be started again.
        internal static bool CanStopService(System.ServiceProcess.ServiceControllerStatus status)
        {
            return status == System.ServiceProcess.ServiceControllerStatus.Running
                || status == System.ServiceProcess.ServiceControllerStatus.StartPending
                || status == System.ServiceProcess.ServiceControllerStatus.ContinuePending;
        }

        private System.ServiceProcess.ServiceControllerStatus? ReadServiceStatus(string serviceName)
        {
            try
            {
                using (var sc = new System.ServiceProcess.ServiceController(serviceName))
                    return sc.Status;
            }
            catch (Exception ex)
            {
                if (IsServiceMissing(ex)) return null;
                throw new InvalidOperationException("No se pudo leer el estado del servicio " + serviceName + " (" + ex.Message + "); no se cambió nada.", ex);
            }
        }

        internal static bool IsServiceMissing(Exception ex)
        {
            var win32 = (ex == null ? null : ex.InnerException ?? ex) as System.ComponentModel.Win32Exception;
            return win32 != null && win32.NativeErrorCode == 1060; // ERROR_SERVICE_DOES_NOT_EXIST
        }

        private readonly object _changeLogLock = new object();
        internal string ChangeLogPath { get { return Path.Combine(Path.GetDirectoryName(_changesPath), "registro-cambios.log"); } }

        // Every system write, its outcome, a re-read of the value afterwards and the Microsoft page that documents it,
        // appended to registro-cambios.log under the session (#hhmmss) and origin that started it: what was changed,
        // from where, what failed, what is still there and whether Windows documents it can always be answered.
        private void LogOperation(string action, string tweakId, Dictionary<string, object> op, Exception error)
        {
            string result = error != null ? (GetBool(op, "allowFailure") ? "TOLERADO: " : "FALLO: ") + (error.Message.Split('\r', '\n').FirstOrDefault(l => l.Trim().Length > 0) ?? error.GetType().Name)
                : "OK · " + VerifyOperation(op);
            var tweak = _tweaks.FirstOrDefault(t => GetStr(t, "id") == tweakId.Split('#')[0]);
            WriteChangeLog(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " | #" + (_changeSession ?? "-") + " | " + action + " | " + tweakId + " | " + FullOperation(op) + " | " + result
                + " | fuente: " + (tweak != null ? DescribeSource(tweak, op) : tweakId == PowerRepairId ? "powercfg · " + PowercfgDocs : tweakId.StartsWith(StartupChangePrefix) ? "SIN DOCUMENTACIÓN OFICIAL · mismo mecanismo que el Administrador de tareas" : "no está en el catálogo"));
        }

        private void WriteChangeLog(string line)
        {
            try { lock (_changeLogLock) { Directory.CreateDirectory(Path.GetDirectoryName(ChangeLogPath)); File.AppendAllText(ChangeLogPath, line + Environment.NewLine); } }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        // The catalog's official source whose cover matches this operation (cover = text found in the logged
        // operation, optionally "|" and the term the page must contain; scripts/check-official-sources.mjs checks
        // both against the live pages). Null when Microsoft documents none of it.
        internal Dictionary<string, object> OfficialSourceFor(Dictionary<string, object> tweak, Dictionary<string, object> op)
        {
            string text = FullOperation(op);
            foreach (var s in ConvertToDictList(tweak.ContainsKey("sources") ? tweak["sources"] : null))
                foreach (object cover in s.ContainsKey("covers") && s["covers"] is System.Collections.IEnumerable ? (System.Collections.IEnumerable)s["covers"] : new object[0])
                    if (text.IndexOf(Convert.ToString(cover).Split('|')[0], StringComparison.OrdinalIgnoreCase) >= 0) return s;
            return null;
        }

        internal string DescribeSource(Dictionary<string, object> tweak, Dictionary<string, object> op)
        {
            var s = OfficialSourceFor(tweak, op);
            if (s == null) return "SIN DOCUMENTACIÓN OFICIAL";
            return (GetBool(s, "deprecated") ? "OBSOLETO según Microsoft · " : GetStr(s, "url").Contains("/previous-versions/") ? "documentación archivada · " : "")
                + GetStr(s, "title") + " · " + GetStr(s, "url");
        }

        // "oficial", "parcial (2 de 3)" or "sin documentación oficial": how much of a tweak Microsoft documents.
        internal string DocumentationStatus(Dictionary<string, object> tweak)
        {
            var ops = ConvertToDictList(tweak.ContainsKey("applyOps") ? tweak["applyOps"] : null);
            int documented = ops.Count(op => { var s = OfficialSourceFor(tweak, op); return s != null && !GetBool(s, "deprecated"); });
            return documented == 0 ? "sin documentación oficial" : documented == ops.Count ? "oficial" : "parcial (" + documented + " de " + ops.Count + ")";
        }

        private string FullOperation(Dictionary<string, object> op)
        {
            string type = GetStr(op, "type");
            if (type == "powercfg") return "powercfg " + GetStr(op, "args");
            if (type == "service_stop" || type == "service_start") return type + " " + GetStr(op, "name");
            if (type == "appx_remove") return "Remove-AppxPackage -AllUsers + Remove-AppxProvisionedPackage -Online · " + GetStr(op, "name");
            if (type == "appx_install") return "winget install --source msstore · " + GetStr(op, "name");
            if (type == "appx_restore") return "Microsoft Store · apps del diario";
            string target = GetStr(op, "hive") + "\\" + GetStr(op, "key") + " › " + (GetStr(op, "name").Length > 0 ? GetStr(op, "name") : "(predeterminado)");
            return type == "reg_delete" ? "borrar " + target : type == "reg_delete_tree" ? "borrar árbol " + GetStr(op, "hive") + "\\" + GetStr(op, "key") : target + " = " + GetStr(op, "value");
        }

        // What the system holds right now for the place an op writes; "" when there is nothing to read back.
        internal string CurrentValue(Dictionary<string, object> op)
        {
            string type = GetStr(op, "type");
            if (type.StartsWith("reg_") && type != "reg_delete_tree")
                using (var k = TweakHive(op).OpenSubKey(GetStr(op, "key")))
                {
                    object v = k == null ? null : k.GetValue(GetStr(op, "name"), null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    return v == null ? "(no existe)" : v is string[] ? string.Join(";", (string[])v) : Convert.ToString(v);
                }
            if (type != "powercfg") return "";
            string[] p = GetStr(op, "args").Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            if (p.Length == 5 && (p[0].Equals("/setacvalueindex", StringComparison.OrdinalIgnoreCase) || p[0].Equals("/setdcvalueindex", StringComparison.OrdinalIgnoreCase)))
            {
                string scheme = p[1].Equals("scheme_current", StringComparison.OrdinalIgnoreCase) ? ActiveSchemeGuid() : p[1];
                return Convert.ToString(ReadPowerIndex(scheme, p[2], p[3], p[0].StartsWith("/setac", StringComparison.OrdinalIgnoreCase)));
            }
            if (p.Length == 2 && p[0].Equals("/setactive", StringComparison.OrdinalIgnoreCase)) return "plan activo " + ActiveSchemeGuid();
            return "";
        }

        private string VerifyOperation(Dictionary<string, object> op)
        {
            try
            {
                string type = GetStr(op, "type");
                if (type == "appx_remove" || type == "appx_install")
                {
                    string name = GetStr(op, "name");
                    if (!IsAllowedAppxPackage(name)) return "paquete no permitido";
                    if (type == "appx_install" && string.IsNullOrEmpty(AppxStoreIds[name])) return name + ": reinstálala desde Microsoft Store";
                    // Right after a joint removal its own re-read is the answer: no extra session per app.
                    Dictionary<string, object> known;
                    var state = type == "appx_remove" && _appxKnown != null && _appxKnown.TryGetValue(name, out known) && known.ContainsKey("after") ? (Dictionary<string, object>)known["after"] : ReadAppxPackage(name);
                    bool matches = type == "appx_remove" ? !GetBool(state, "installed") && !GetBool(state, "provisioned") : GetBool(state, "currentUserInstalled");
                    return matches ? "verificado" : "NO COINCIDE: " + name;
                }
                bool? holds = type == "reg_delete" ? null : OperationHolds(op);
                if (holds.HasValue) return holds.Value ? "verificado" : "NO COINCIDE: ahora " + CurrentValue(op);
                string now = CurrentValue(op);
                if (now.Length == 0) return "sin relectura";
                if (type == "reg_delete") return now == "(no existe)" ? "verificado: ya no existe" : "SIGUE EXISTIENDO: " + now;
                string expected = GetStr(op, "value");
                if (type == "reg_dword") expected = Convert.ToString(ToRegistryDword(op["value"]));
                if (type == "powercfg")
                {
                    string[] p = GetStr(op, "args").Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                    expected = p.Length == 5 ? p[4] : p.Length == 2 && !p[1].Equals("scheme_current", StringComparison.OrdinalIgnoreCase) ? p[1] : null;
                    if (expected == null) return "sin relectura";
                    bool same = p.Length == 5 ? PowerIndexMatches(now, expected) : now.IndexOf(expected, StringComparison.OrdinalIgnoreCase) >= 0;
                    return same ? "verificado" : "NO COINCIDE: ahora " + now;
                }
                return now == expected ? "verificado" : "NO COINCIDE: ahora " + now;
            }
            catch (Exception ex) { return "no se pudo releer: " + ex.Message; }
        }

        internal static bool PowerIndexMatches(string now, string expected)
        {
            long a, b;
            return long.TryParse(now, out a) && long.TryParse(expected, out b) && a == b;
        }

        // Every catalog tweak, value by value: what the PC holds now, Blackwall's value and Windows' value, plus the
        // journal. One file that answers what is still applied and what a revert left behind.
        internal string BuildTweakStateReport()
        {
            var text = new StringBuilder();
            text.AppendLine("Estado de los ajustes de Blackwall · " + DateTime.Now.ToString("yyyy-MM-dd HH:mm") + " · " + Environment.MachineName);
            text.AppendLine("Equipo: " + HardwareSummary());
            text.AppendLine("Registro de operaciones: " + ChangeLogPath);
            text.AppendLine();
            foreach (var t in _tweaks)
            {
                bool full = false, part = false;
                if (IsPreference(t))
                {
                    // A preference is the user's choice either way: its state is reported, never as something Blackwall applied.
                    bool on = false;
                    try { on = PreferenceOn(t); } catch (Exception) { }
                    text.AppendLine("[preferencia: " + (on ? "activada" : "desactivada") + "] " + GetStr(t, "id") + " — " + TweakName(t));
                    continue;
                }
                try { full = IsTweakActive(t); part = !full && IsTweakTouched(t); } catch (Exception) { }
                string unmet = UnmetRequirement(t);
                text.AppendLine("[" + (full ? "APLICADO" : part ? "APLICADO EN PARTE" : "no aplicado") + "] " + GetStr(t, "id") + " — " + (GetStr(t, "shortTitle").Length > 0 ? GetStr(t, "shortTitle") : GetStr(t, "title")) + (unmet != null ? " (no corresponde: " + unmet + ")" : "") + " · documentación: " + DocumentationStatus(t));
                if (!full && !part) continue;
                foreach (var s in ConvertToDictList(t.ContainsKey("sources") ? t["sources"] : null).Where(s => GetStr(s, "note").Length > 0))
                    text.AppendLine("    Nota: " + GetStr(s, "note") + " (" + GetStr(s, "url") + ")");
                var undo = t.ContainsKey("undoOps") ? ConvertToDictList(t["undoOps"]) : new List<Dictionary<string, object>>();
                foreach (var op in ConvertToDictList(t.ContainsKey("applyOps") ? t["applyOps"] : null))
                {
                    string now;
                    try { now = CurrentValue(op); } catch (Exception ex) { now = "no se pudo leer: " + ex.Message; }
                    if (now.Length == 0) continue;
                    var windows = undo.FirstOrDefault(u => GetStr(u, "type") == GetStr(op, "type") ? FullOperation(u).Split('=')[0] == FullOperation(op).Split('=')[0] : GetStr(u, "type") == "reg_delete" && GetStr(u, "key").Equals(GetStr(op, "key"), StringComparison.OrdinalIgnoreCase) && GetStr(u, "name") == GetStr(op, "name"));
                    text.AppendLine("    " + FullOperation(op) + "  →  ahora: " + now + "  ·  Windows: " + (windows == null ? "?" : GetStr(windows, "type") == "reg_delete" ? "(no existe)" : GetStr(windows, "type") == "powercfg" ? GetStr(windows, "args").Split(' ').Last() : GetStr(windows, "value")));
                    text.AppendLine("        fuente: " + DescribeSource(t, op));
                }
            }
            text.AppendLine();
            text.AppendLine("Cambios guardados por Blackwall (" + _changes.Count + "):");
            foreach (var c in _changes) text.AppendLine("    " + GetStr(c, "at") + " · " + GetStr(c, "id") + " · " + ConvertToDictList(c["restoreOps"]).Count + " valores");
            return text.ToString();
        }

        // Read only: Windows' own record of the 2011 → 2023 Secure Boot certificate rollout. Blackwall never writes
        // Secure Boot, BCD or firmware. https://support.microsoft.com/en-us/servicing/os/secure-boot/2025/09/registry-key-updates-for-secure-boot-windows-devices-with-it-managed-updates
        private static string ReadSecureBootCerts(bool secureBootOn)
        {
            string status = null;
            int error = 0;
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing"))
                {
                    if (key != null)
                    {
                        status = Convert.ToString(key.GetValue("UEFICA2023Status"));
                        object raw = key.GetValue("UEFICA2023Error");
                        if (raw is int) error = (int)raw;
                    }
                }
            }
            catch { }
            return DescribeSecureBootCerts(secureBootOn, status, error);
        }

        internal static string DescribeSecureBootCerts(bool secureBootOn, string status, int error)
        {
            string text;
            if (!secureBootOn) text = "No aplica: Secure Boot desactivado";
            else if (string.Equals(status, "Updated", StringComparison.OrdinalIgnoreCase)) text = "Actualizados (2023)";
            else if (string.Equals(status, "InProgress", StringComparison.OrdinalIgnoreCase)) text = "En curso: deja el cargador conectado al reiniciar";
            else if (string.Equals(status, "NotStarted", StringComparison.OrdinalIgnoreCase)) text = "Pendientes: actualiza la BIOS desde la web del fabricante antes de Windows Update";
            else text = "Sin datos de Windows todavía";
            return error != 0 ? text + " · error 0x" + error.ToString("X") : text;
        }

        internal const string RepairSchemeGuid ="b1ac0a11-5e7f-4d2a-9c3e-0000000002ba";
        private const string BalancedSchemeGuid = "381b4222-f694-41f0-9685-ff5bb260df2e";
        internal const string PowerRepairId = "power_plan_repair";
        private const string PowercfgDocs = "https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/powercfg-command-line-options";
        internal string PowerPlansFolder { get { return Path.Combine(Path.GetDirectoryName(_changesPath), "planes"); } }

        private string RunPowercfg(string args)
        {
            int exitCode;
            string output = RunSystemToolDirect("powercfg.exe", args, out exitCode);
            if (exitCode != 0) throw new InvalidOperationException("powercfg " + args.Split(' ')[0] + " devolvió " + exitCode + (string.IsNullOrWhiteSpace(output) ? "" : ": " + output.Trim()));
            return output;
        }

        private async Task RepairPowerPlanAsync()
        {
            if (!TryBeginSystemChange("Reparar plan de energía")) return;
            try
            {
                if (!_confirmPowerRepair() || !await EnsureRestorePointAsync()) return;
                string folder = await RepairPowerPlanCoreAsync();
                SetStatus("● Plan Equilibrado nuevo activo. Copia de tus planes en " + folder, "Reinicia si notas el equipo lento");
                RenderCurrentTab();
            }
            catch (Exception ex) { SetStatus("✕ No se pudo reparar el plan de energía: " + ex.Message, "Consulta Actividad"); AppendLog("Reparar plan de energía: " + ex.Message, "ERROR"); }
            finally { EndSystemChange(); }
        }

        private bool ConfirmPowerRepair()
        {
            StackPanel body;
            WrapPanel actions;
            Window dialog = CreateAppDialog("Reparar plan de energía", 540, out body, out actions);
            body.Children.Add(DialogText("Un plan de energía puede guardar valores ocultos que frenan el procesador y que no se ven en Configuración. Esto lo arregla sin borrar nada:", TextPrimary, 12.5));
            body.Children.Add(DialogText("1. Comprueba el punto de restauración; si no existe o se borró, te pide crearlo y no sigue sin él.", TextSecondary, 12));
            body.Children.Add(DialogText("2. Guarda una copia de todos tus planes en " + PowerPlansFolder + ". Si una copia falla, se detiene sin cambiar nada.", TextSecondary, 12));
            body.Children.Add(DialogText("3. Crea «Equilibrado (Blackwall)», una copia del plan Equilibrado de Windows con el estado máximo del procesador al 100 %, lo comprueba y lo activa.", TextSecondary, 12));
            body.Children.Add(DialogText("4. Tus planes anteriores se quedan como estaban. «Revertir todo» vuelve a activar el que usabas.", TextSecondary, 12));
            bool confirmed = false;
            AddDialogButton(actions, "Cancelar", false).Click += (s, e) => dialog.Close();
            AddDialogButton(actions, "Reparar", true).Click += (s, e) => { confirmed = true; dialog.Close(); };
            ShowAppDialog(dialog);
            return confirmed;
        }

        // Exports every plan first (a failed export changes nothing), journals how to go back, then activates a fresh
        // copy of Windows' Balanced plan under Blackwall's own GUID. No user plan is ever deleted. Returns the backup folder.
        // A full copy of every plan, checked file by file: individual values are journaled anyway, but a plan that already
        // carried hidden values (another tool, an older Blackwall) can only be brought back whole from this copy.
        private void ExportPowerPlans(string folder, IEnumerable<string> plans)
        {
            Directory.CreateDirectory(folder);
            foreach (string guid in plans)
            {
                string file = Path.Combine(folder, guid + ".pow");
                _powercfg("/export \"" + file + "\" " + guid);
                if (!File.Exists(file) || new FileInfo(file).Length == 0) throw new InvalidOperationException("no se pudo guardar la copia del plan " + guid + "; no se cambió nada");
            }
        }

        private string _powerPlansBackup;

        // Names sort by time (ImportSchemeIfMissing takes the newest); a second backup in the same millisecond gets a suffix.
        private string NewPlansBackupFolder()
        {
            string stamp = Path.Combine(PowerPlansFolder, DateTime.Now.ToString("yyyyMMdd-HHmmss-fff")), folder = stamp;
            for (int n = 2; Directory.Exists(folder); n++) folder = stamp + "-" + n;
            return folder;
        }

        // A plan the journal must reactivate may be gone (deleted by a later change or by the user): it comes back from
        // the newest backup that holds it. powercfg /import file GUID keeps the GUID (powercfg-command-line-options).
        private void ImportSchemeIfMissing(string guid)
        {
            if (_powercfg("/list").IndexOf(guid, StringComparison.OrdinalIgnoreCase) >= 0) return;
            string file = !Directory.Exists(PowerPlansFolder) ? null : Directory.GetDirectories(PowerPlansFolder).OrderByDescending(d => d, StringComparer.Ordinal)
                .Select(d => Path.Combine(d, guid.ToLowerInvariant() + ".pow")).FirstOrDefault(File.Exists);
            if (file == null) throw new InvalidOperationException("el plan de energía " + guid + " ya no existe y no hay copia para recuperarlo");
            _powercfg("/import \"" + file + "\" " + guid);
            AppendLog("Plan de energía " + guid + " recuperado de la copia " + file, "info", "Seguridad");
        }

        internal bool TouchesPowerPlan(Dictionary<string, object> tweak)
        {
            return ConvertToDictList(tweak.ContainsKey("applyOps") ? tweak["applyOps"] : null).Any(op => GetStr(op, "type") == "powercfg");
        }

        // Once per session, before the first optimization that changes a power plan.
        private string BackupPowerPlansOnce()
        {
            if (_powerPlansBackup != null) return _powerPlansBackup;
            var plans = SchemeGuidPattern.Matches(_powercfg("/list")).Cast<Match>().Select(m => m.Value.ToLowerInvariant()).Distinct().ToList();
            if (plans.Count == 0) throw new InvalidOperationException("powercfg no listó ningún plan de energía");
            string folder = NewPlansBackupFolder();
            ExportPowerPlans(folder, plans);
            AppendLog("Copia de tus planes de energía guardada en " + folder, "info", "Seguridad");
            return _powerPlansBackup = folder;
        }

        internal async Task<string> RepairPowerPlanCoreAsync()
        {
            var activity = BeginOperation("Reparar plan de energía", "Optimización", 3);
            try
            {
                string folder = NewPlansBackupFolder();
                StepOperation(activity, "Copia de seguridad de todos los planes");
                var state = await Task.Run(() =>
                {
                    var plans = SchemeGuidPattern.Matches(_powercfg("/list")).Cast<Match>().Select(m => m.Value.ToLowerInvariant()).Distinct().ToList();
                    string active = SchemeGuidPattern.Match(_powercfg("/getactivescheme")).Value.ToLowerInvariant();
                    if (active.Length == 0) throw new InvalidOperationException("powercfg no informó el plan activo; no se cambió nada");
                    if (!plans.Contains(BalancedSchemeGuid)) throw new InvalidOperationException("este equipo no tiene el plan Equilibrado de Windows; no se cambió nada");
                    ExportPowerPlans(folder, plans);
                    return new { plans, active };
                });

                // Repairing again keeps the first repair's way back and its place in the journal: changes made after it
                // (Máximo rendimiento, say) still unwind before it, and Revertir todo ends on the user's original plan.
                var earlier = _changes.Where(c => GetStr(c, "id") == PowerRepairId).ToList();
                string previous = earlier.SelectMany(c => ConvertToDictList(c["restoreOps"])).Select(o => GetStr(o, "args")).Where(a => a.StartsWith("/setactive ")).Select(a => a.Substring(11)).FirstOrDefault()
                    ?? (state.active != RepairSchemeGuid ? state.active : BalancedSchemeGuid);
                var entry = new Dictionary<string, object> { { "id", PowerRepairId }, { "title", "Reparar plan de energía" }, { "at", DateTime.Now.ToString("yyyy-MM-dd HH:mm") }, { "restoreOps", new List<Dictionary<string, object>> {
                    new Dictionary<string, object> { { "type", "powercfg" }, { "args", "/setactive " + previous } },
                    new Dictionary<string, object> { { "type", "powercfg" }, { "args", "/delete " + RepairSchemeGuid }, { "allowFailure", true } } } } };
                int at = earlier.Count > 0 ? _changes.IndexOf(earlier[0]) : _changes.Count;
                foreach (var e in earlier) _changes.Remove(e);
                _changes.Insert(Math.Min(at, _changes.Count), entry);
                try { SaveJournal(); }
                catch { _changes.Remove(entry); _changes.InsertRange(Math.Min(at, _changes.Count), earlier); throw; }

                StepOperation(activity, "Crear «Equilibrado (Blackwall)» con el procesador al 100 %");
                await Task.Run(() =>
                {
                    Action<string> run = args =>
                    {
                        var op = new Dictionary<string, object> { { "type", "powercfg" }, { "args", args } };
                        try { _powercfg(args); LogOperation("REPARAR ENERGÍA", PowerRepairId, op, null); }
                        catch (Exception ex) { LogOperation("REPARAR ENERGÍA", PowerRepairId, op, ex); throw; }
                    };
                    bool replaced = state.plans.Contains(RepairSchemeGuid), created = false;
                    try
                    {
                        if (replaced)
                        {
                            if (state.active == RepairSchemeGuid) run("/setactive " + BalancedSchemeGuid);
                            run("/delete " + RepairSchemeGuid);
                        }
                        run("/duplicatescheme " + BalancedSchemeGuid + " " + RepairSchemeGuid);
                        created = true;
                        run("/changename " + RepairSchemeGuid + " \"Equilibrado (Blackwall)\" \"Copia del plan Equilibrado de Windows con el procesador al 100 %, creada por Blackwall\"");
                        // The copy inherits whatever Balanced carries; a capped maximum processor state is what keeps the GHz low.
                        // PROCTHROTTLEMAX ranges 0-100 %: https://learn.microsoft.com/en-us/windows-hardware/customize/power-settings/options-for-perf-state-engine-maxperformance
                        run("/setacvalueindex " + RepairSchemeGuid + " SUB_PROCESSOR PROCTHROTTLEMAX 100");
                        run("/setdcvalueindex " + RepairSchemeGuid + " SUB_PROCESSOR PROCTHROTTLEMAX 100");
                        var maxState = Regex.Matches(_powercfg("/qh " + RepairSchemeGuid + " SUB_PROCESSOR PROCTHROTTLEMAX"), "0x[0-9a-fA-F]{8}").Cast<Match>().Select(m => Convert.ToInt64(m.Value, 16)).ToList();
                        if (maxState.Count < 2 || maxState.Skip(maxState.Count - 2).Any(v => v != 100))
                            throw new InvalidOperationException("Windows no dejó el procesador al 100 % en el plan nuevo");
                        run("/setactive " + RepairSchemeGuid);
                        if (SchemeGuidPattern.Match(_powercfg("/getactivescheme")).Value.ToLowerInvariant() != RepairSchemeGuid)
                            throw new InvalidOperationException("Windows no activó el plan nuevo");
                    }
                    catch
                    {
                        // Half way: drop the unfinished copy, put back the one it replaced (exported above) and the plan that was active.
                        try
                        {
                            if (created) { run("/setactive " + BalancedSchemeGuid); run("/delete " + RepairSchemeGuid); }
                            if (replaced && _powercfg("/list").IndexOf(RepairSchemeGuid, StringComparison.OrdinalIgnoreCase) < 0)
                                run("/import \"" + Path.Combine(folder, RepairSchemeGuid + ".pow") + "\" " + RepairSchemeGuid);
                            ImportSchemeIfMissing(state.active);
                            run("/setactive " + state.active);
                        }
                        catch (Exception rollback) { AppendLog("Reparar plan de energía: no se pudo volver al plan anterior (" + rollback.Message + "); tus planes están en " + folder, "ERROR"); }
                        throw;
                    }
                });
                StepOperation(activity, "Comprobado: «Equilibrado (Blackwall)» es el plan activo");
                CompleteOperation(activity, true, "Plan Equilibrado nuevo activo · copia de tus planes en " + folder);
                return folder;
            }
            catch (Exception ex)
            {
                CompleteOperation(activity, false, "Reparar plan de energía: " + ex.Message);
                throw;
            }
        }

        // «Restablecer todo» undoes optimizations only: a repaired power plan or a startup program the user switched
        // off are decisions, not tweaks, and stay (Revertir todo can still undo them).
        private static bool IsOptimizationChange(Dictionary<string, object> change)
        {
            string id = Convert.ToString(change.ContainsKey("id") ? change["id"] : "");
            return id != PowerRepairId && !id.StartsWith(StartupChangePrefix) && !id.EndsWith("#on") && !id.EndsWith("#off");
        }

        // ── Programas de inicio ──
        // The same switch Task Manager uses: StartupApproved\{Run,Run32,StartupFolder} holds 12 bytes per program, the
        // first one even (02) when it starts with Windows and odd (03) when it is disabled, then the FILETIME of the change.
        // Microsoft does not document the format; a program switched here shows the same way in Task Manager.
        internal const string StartupChangePrefix = "startup:";
        private const string StartupApprovedRoot = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\";

        internal static bool IsStartupApprovedKey(string key)
        {
            return new[] { "Run", "Run32", "StartupFolder" }.Any(sub => key.Equals(StartupApprovedRoot + sub, StringComparison.OrdinalIgnoreCase));
        }

        internal static bool StartupEnabled(byte[] approved)
        {
            return approved == null || approved.Length == 0 || (approved[0] & 1) == 0;
        }

        internal List<Dictionary<string, object>> ReadStartupEntries()
        {
            var entries = new List<Dictionary<string, object>>();
            Action<string, string, string, string, string> add = (hive, sub, name, command, scope) =>
            {
                RegistryKey root = hive == "HKLM" ? Registry.LocalMachine : Registry.CurrentUser;
                byte[] approved;
                using (var k = root.OpenSubKey(StartupApprovedRoot + sub)) approved = k == null ? null : k.GetValue(name) as byte[];
                entries.Add(new Dictionary<string, object> { { "name", name }, { "command", command }, { "scope", scope }, { "hive", hive }, { "key", StartupApprovedRoot + sub }, { "enabled", StartupEnabled(approved) } });
            };
            Action<RegistryKey, string, string, string, string> fromRun = (root, hive, path, sub, scope) =>
            {
                using (var k = root.OpenSubKey(path))
                    if (k != null) foreach (string n in k.GetValueNames().Where(n => n.Length > 0)) add(hive, sub, n, Convert.ToString(k.GetValue(n)), scope);
            };
            fromRun(Registry.CurrentUser, "HKCU", @"Software\Microsoft\Windows\CurrentVersion\Run", "Run", "Tu usuario");
            fromRun(Registry.LocalMachine, "HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Run", "Todos los usuarios");
            fromRun(Registry.LocalMachine, "HKLM", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Run32", "Todos los usuarios");
            foreach (var folder in new[] { new { path = Environment.GetFolderPath(Environment.SpecialFolder.Startup), hive = "HKCU", scope = "Tu usuario" }, new { path = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), hive = "HKLM", scope = "Todos los usuarios" } })
                if (Directory.Exists(folder.path))
                    foreach (string file in Directory.GetFiles(folder.path).Where(p => !Path.GetFileName(p).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)))
                        add(folder.hive, "StartupFolder", Path.GetFileName(file), file, folder.scope + " · carpeta Inicio");
            return entries.OrderBy(e => GetStr(e, "name"), StringComparer.CurrentCultureIgnoreCase).ToList();
        }

        // Journaled like any change: «Revertir todo» puts back the exact earlier switch.
        internal async Task SetStartupEnabledAsync(Dictionary<string, object> entry, bool enable)
        {
            string name = GetStr(entry, "name");
            if (!TryBeginSystemChange("Programas de inicio · " + name + (enable ? " (activar)" : " (desactivar)"))) return;
            try
            {
                if (!await EnsureRestorePointAsync()) return;
                var data = new byte[12];
                data[0] = enable ? (byte)2 : (byte)3;
                if (!enable) BitConverter.GetBytes(DateTime.UtcNow.ToFileTimeUtc()).CopyTo(data, 4);
                string title = (enable ? "Iniciar con Windows: " : "No iniciar con Windows: ") + name;
                var change = new Dictionary<string, object> { { "id", StartupChangePrefix + GetStr(entry, "hive") + "\\" + GetStr(entry, "key") + "\\" + name }, { "title", title }, { "shortTitle", title },
                    { "applyOps", new List<Dictionary<string, object>> { new Dictionary<string, object> { { "type", "reg_value" }, { "hive", GetStr(entry, "hive") }, { "key", GetStr(entry, "key") }, { "name", name }, { "kind", "Binary" }, { "value", Convert.ToBase64String(data) } } } } };
                await _executeTweakAction(change, true);
                SetStatus("● " + title, "Se aplica en el próximo inicio de sesión");
            }
            catch (Exception ex) { SetStatus("✕ No se pudo cambiar «" + name + "»: " + ex.Message, "Consulta Actividad"); AppendLog(name + ": " + ex.Message, "ERROR"); }
            finally { EndSystemChange(); RenderCurrentTab(); }
        }

        private bool _startupExpanded;

        private UIElement BuildStartupEntries()
        {
            var stack = new StackPanel();
            List<Dictionary<string, object>> entries;
            try { entries = ReadStartupEntries(); }
            catch (Exception ex) { entries = new List<Dictionary<string, object>>(); AppendLog("No se pudieron leer los programas de inicio: " + ex.Message, "warn", "Sistema"); }
            stack.Children.Add(new TextBlock { Text = entries.Count(e => GetBool(e, "enabled")) + " de " + entries.Count + " se abren con Windows", Foreground = TextPrimary, FontWeight = FontWeights.SemiBold, FontSize = 12.5, Margin = new Thickness(0, 10, 0, 0) });
            stack.Children.Add(new TextBlock { Text = "Usa el mismo interruptor que el Administrador de tareas (Microsoft no documenta su formato): no borra nada y se puede revertir con «Revertir todo». Antes se comprueba el punto de restauración.", Foreground = TextSecondary, FontSize = 12.3, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 8) });
            if (_sessionAccount != null)
            {
                stack.Children.Add(new Border
                {
                    BorderBrush = RiskHighText,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(10),
                    Padding = new Thickness(12, 8, 12, 8),
                    Margin = new Thickness(0, 0, 0, 8),
                    Child = new TextBlock { Text = "Blackwall se abrió con la cuenta " + WindowsIdentity.GetCurrent().Name + ", pero la sesión es de " + _sessionAccount + ". Las entradas marcadas «Tu usuario» pertenecen a esa otra cuenta y no pueden cambiarse desde aquí.", Foreground = TextPrimary, FontSize = 12, TextWrapping = TextWrapping.Wrap }
                });
            }
            if (entries.Count == 0) stack.Children.Add(new TextBlock { Text = "No hay programas configurados para iniciarse con Windows.", Foreground = TextSecondary, FontSize = 12.3 });
            foreach (var e in entries)
            {
                var entry = e;
                bool on = GetBool(entry, "enabled");
                bool otherUserEntry = _sessionAccount != null && GetStr(entry, "hive") == "HKCU";
                var row = new DockPanel { Margin = new Thickness(0, 4, 0, 4) };
                Button toggle = CreateStyledButton(on ? "Desactivar" : "Activar", !on && !otherUserEntry);
                toggle.IsEnabled = !otherUserEntry;
                if (otherUserEntry) toggle.ToolTip = "Pertenece a otra cuenta; abre Blackwall desde la sesión de " + _sessionAccount;
                toggle.Margin = new Thickness(8, 0, 0, 0);
                toggle.Click += async (s, ev) => await RunUiActionAsync("startup", toggle, () => SetStartupEnabledAsync(entry, !on));
                DockPanel.SetDock(toggle, Dock.Right);
                row.Children.Add(toggle);
                var state = new TextBlock { Text = on ? "Se abre al iniciar" : "Desactivado", Foreground = on ? TextPrimary : TextSecondary, FontSize = 12, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 0, 0, 0) };
                DockPanel.SetDock(state, Dock.Right);
                row.Children.Add(state);
                var text = new StackPanel();
                text.Children.Add(new TextBlock { Text = GetStr(entry, "name"), Foreground = TextPrimary, FontWeight = FontWeights.SemiBold, FontSize = 12.5, TextTrimming = TextTrimming.CharacterEllipsis });
                text.Children.Add(new TextBlock { Text = GetStr(entry, "scope") + " · " + GetStr(entry, "command"), ToolTip = GetStr(entry, "command"), Foreground = TextSecondary, FontSize = 11.5, TextTrimming = TextTrimming.CharacterEllipsis });
                row.Children.Add(text);
                stack.Children.Add(row);
            }
            return stack;
        }

        // ── Liberar espacio ──
        // Temporary files older than a day (anything in use or newer is left alone) and Microsoft's documented component
        // store cleanup without /ResetBase, so installed updates can still be uninstalled. Neither is journaled: deleted
        // temporary files cannot come back, which the confirmation says.
        internal static long DeleteOldTempFiles(string folder, DateTime olderThan, bool dryRun)
        {
            long bytes = 0;
            if (!Directory.Exists(folder)) return 0;
            try { if ((File.GetAttributes(folder) & FileAttributes.ReparsePoint) != 0) return 0; }
            catch (IOException) { return 0; }
            catch (UnauthorizedAccessException) { return 0; }
            // Walked by hand: .NET's recursive search enters folder links (junctions), and anything behind one in Temp
            // could be another user's or the system's files deleted with administrator rights.
            var files = new List<string>();
            var pending = new Stack<string>();
            pending.Push(folder);
            while (pending.Count > 0)
            {
                string current = pending.Pop();
                try
                {
                    files.AddRange(Directory.GetFiles(current));
                    foreach (string sub in Directory.GetDirectories(current))
                        if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) == 0) pending.Push(sub);
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
            foreach (string file in files)
            {
                try
                {
                    var info = new FileInfo(file);
                    if (info.LastWriteTimeUtc > olderThan.ToUniversalTime() || (info.Attributes & (FileAttributes.System | FileAttributes.ReparsePoint)) != 0) continue;
                    long size = info.Length;
                    if (!dryRun) info.Delete();
                    bytes += size;
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
            return bytes;
        }

        internal static string[] TempFoldersForAccount(string sessionAccount, string userTemp, string winTemp)
        {
            if (!string.IsNullOrEmpty(sessionAccount)) return new[] { winTemp };
            return new[] { userTemp, winTemp }.Where(p => !string.IsNullOrEmpty(p)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        }

        private IEnumerable<string> TempFolders()
        {
            return TempFoldersForAccount(_sessionAccount, Path.GetTempPath(), Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp"));
        }

        private long _tempBytes = -1;

        private UIElement BuildCleanupCard()
        {
            Border card = CreateCardContainer();
            card.Margin = new Thickness(0, 0, 0, 14);
            var stack = new StackPanel();
            stack.Children.Add(new TextBlock { Text = "Liberar espacio", Foreground = TextPrimary, FontWeight = FontWeights.Bold, FontSize = 14 });
            stack.Children.Add(new TextBlock { Text = "Archivos temporales de más de un día (los que están en uso no se tocan) y la limpieza de componentes de Windows Update que documenta Microsoft, sin /ResetBase: las actualizaciones instaladas se pueden seguir desinstalando. Lo borrado no se puede recuperar." + (_sessionAccount != null ? " Con otra cuenta activa, solo se revisa Windows\\Temp (no tu %TEMP% personal)." : ""), Foreground = TextSecondary, FontSize = 12.3, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 8) });
            var actions = new WrapPanel();
            Button temp = CreateStyledButton(_tempBytes < 0 ? "Calcular temporales" : "Borrar temporales (" + FormatBytes(_tempBytes) + ")", _tempBytes > 0);
            temp.Margin = new Thickness(0, 0, 8, 0);
            temp.Click += async (s, e) => await RunUiActionAsync("cleanup", temp, CleanTempAsync);
            actions.Children.Add(temp);
            Button dism = CreateStyledButton("Limpiar componentes de Windows Update", false);
            dism.ToolTip = "DISM /Online /Cleanup-Image /StartComponentCleanup · learn.microsoft.com/windows-hardware/manufacture/desktop/clean-up-the-winsxs-folder";
            dism.Click += async (s, e) => await RunUiActionAsync("cleanup", dism, CleanComponentStoreAsync);
            actions.Children.Add(dism);
            stack.Children.Add(actions);
            card.Child = stack;
            return card;
        }

        private static string FormatBytes(long bytes)
        {
            return bytes >= 1L << 30 ? (bytes / (double)(1L << 30)).ToString("0.0") + " GB" : (bytes / (double)(1L << 20)).ToString("0") + " MB";
        }

        private async Task CleanTempAsync()
        {
            DateTime cutoff = DateTime.Now.AddDays(-1);
            if (_tempBytes < 0)
            {
                _tempBytes = await Task.Run(() => TempFolders().Sum(f => DeleteOldTempFiles(f, cutoff, true)));
                SetStatus("Temporales de más de un día: " + FormatBytes(_tempBytes), "Pulsa de nuevo para borrarlos");
                RenderCurrentTab();
                return;
            }
            if (!_confirmCleanup("Borrar archivos temporales", "Se borran " + FormatBytes(_tempBytes) + " de archivos temporales de más de un día en " + string.Join(" y ", TempFolders()) + ". Los que están en uso se omiten. No se pueden recuperar.")) return;
            var activity = BeginOperation("Borrar archivos temporales", "Sistema", 1);
            long freed = await Task.Run(() => TempFolders().Sum(f => DeleteOldTempFiles(f, cutoff, false)));
            CompleteOperation(activity, true, FormatBytes(freed) + " liberados");
            SetStatus("● " + FormatBytes(freed) + " de temporales liberados", "Listo");
            _tempBytes = -1;
            RenderCurrentTab();
        }

        private async Task CleanComponentStoreAsync()
        {
            if (!TryBeginSystemChange("Limpiar componentes de Windows Update")) return;
            try
            {
                if (!_confirmCleanup("Limpiar componentes de Windows Update", "Windows borra versiones antiguas de componentes que ya fueron sustituidas por actualizaciones (DISM /StartComponentCleanup, sin /ResetBase). Puede tardar varios minutos. Las actualizaciones instaladas se podrán seguir desinstalando.")) return;
                if (!await EnsureRestorePointAsync()) return;
                var activity = BeginOperation("Limpiar componentes de Windows Update", "Sistema", 1);
                StepOperation(activity, "DISM /Online /Cleanup-Image /StartComponentCleanup");
                int code = -1;
                string output = await Task.Run(() => RunSystemToolDirect("dism.exe", "/Online /Cleanup-Image /StartComponentCleanup", out code, 60 * 60 * 1000));
                bool ok = code == 0 || code == 3010;
                string last = (output ?? "").Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).LastOrDefault() ?? "";
                WriteChangeLog(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " | #" + _changeSession + " | LIMPIEZA | dism | /Online /Cleanup-Image /StartComponentCleanup | " + (ok ? "OK" : "FALLO: código " + code) + " · " + last.Trim() + " | fuente: https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/clean-up-the-winsxs-folder");
                CompleteOperation(activity, ok, ok ? "Componentes antiguos eliminados" : "DISM devolvió " + code + ": " + last.Trim());
                SetStatus(ok ? "● Limpieza de componentes completada" : "✕ DISM devolvió " + code, ok ? "Listo" : last.Trim());
            }
            finally { EndSystemChange(); }
        }

        private bool ConfirmCleanup(string title, string text)
        {
            StackPanel body;
            WrapPanel actions;
            Window dialog = CreateAppDialog(title, 520, out body, out actions);
            body.Children.Add(DialogText(text, TextPrimary, 12.5));
            bool confirmed = false;
            AddDialogButton(actions, "Cancelar", false).Click += (s, e) => dialog.Close();
            AddDialogButton(actions, "Borrar", true).Click += (s, e) => { confirmed = true; dialog.Close(); };
            ShowAppDialog(dialog);
            return confirmed;
        }

        private async Task ExportTweakStateAsync()
        {
            await RefreshTweaksStateNativeAsync();
            string file = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "blackwall-estado-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".txt");
            string report = await Task.Run(() => BuildTweakStateReport());
            File.WriteAllText(file, report, new UTF8Encoding(true));
            AppendLog("Estado de los ajustes guardado en " + file, "SAFETY");
            SetStatus("● Estado de los ajustes guardado en el Escritorio", Path.GetFileName(file));
        }

        // A tweak an older version applied only in part (one step failed) must still be revertible: it counts as
        // applied when any of its values holds Blackwall's value and that value differs from Windows' own (the
        // undo's), so a value that merely coincides with the default on a clean PC never flags anything.
        internal bool IsTweakTouched(Dictionary<string, object> t, Func<string> activeScheme = null)
        {
            if (_changes.Any(c => GetStr(c, "id") == GetStr(t, "id") && ConvertToDictList(c["restoreOps"]).Any(o => GetStr(o, "type") == "appx_install"))) return true;
            var undo = t.ContainsKey("undoOps") ? ConvertToDictList(t["undoOps"]) : new List<Dictionary<string, object>>();
            foreach (var op in t.ContainsKey("applyOps") ? ConvertToDictList(t["applyOps"]) : new List<Dictionary<string, object>>())
            {
                string type = GetStr(op, "type");
                try
                {
                    if (type == "powercfg")
                    {
                        string[] p = GetStr(op, "args").Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                        if (p.Length == 2 && p[0].Equals("/setactive", StringComparison.OrdinalIgnoreCase) && !p[1].Equals("scheme_current", StringComparison.OrdinalIgnoreCase)
                            && (activeScheme ?? (() => ReadPowercfg("/getactivescheme")))().IndexOf(p[1], StringComparison.OrdinalIgnoreCase) >= 0) return true;
                        // A plan value left at Blackwall's number (and Windows' own number is different) still counts.
                        if (p.Length == 5 && (p[0].Equals("/setacvalueindex", StringComparison.OrdinalIgnoreCase) || p[0].Equals("/setdcvalueindex", StringComparison.OrdinalIgnoreCase)))
                        {
                            var windows = undo.FirstOrDefault(u => GetStr(u, "type") == "powercfg" && GetStr(u, "args").StartsWith(p[0] + " ", StringComparison.OrdinalIgnoreCase) && GetStr(u, "args").IndexOf(p[3], StringComparison.OrdinalIgnoreCase) >= 0);
                            if (windows == null || GetStr(windows, "args").EndsWith(" " + p[4])) continue;
                            string scheme = p[1].Equals("scheme_current", StringComparison.OrdinalIgnoreCase) ? SchemeGuidPattern.Match((activeScheme ?? (() => ReadPowercfg("/getactivescheme")))()).Value : p[1];
                            if (ReadPowerIndex(scheme, p[2], p[3], p[0].StartsWith("/setac", StringComparison.OrdinalIgnoreCase)) == Convert.ToInt64(p[4], System.Globalization.CultureInfo.InvariantCulture)) return true;
                        }
                        continue;
                    }
                    if (type != "reg_dword" && type != "reg_sz" && type != "reg_value") continue;
                    var restore = undo.FirstOrDefault(u => GetStr(u, "hive") == GetStr(op, "hive") && GetStr(u, "key").Equals(GetStr(op, "key"), StringComparison.OrdinalIgnoreCase) && GetStr(u, "name").Equals(GetStr(op, "name"), StringComparison.OrdinalIgnoreCase));
                    if (restore == null || (GetStr(restore, "type") != "reg_delete" && GetStr(restore, "value") == GetStr(op, "value"))) continue;
                    if (OperationHolds(op) == true) return true;
                }
                catch (Exception) { } // unreadable means "not shown as Blackwall's", never as applied
            }
            return false;
        }

        // Active only when every verifiable change of applyOps is present, so a half-applied tweak is not shown as active.
        private bool IsTweakActive(Dictionary<string, object> t, Func<string> activeScheme = null)
        {
            string id = GetStr(t, "id");
            if ((id == "laptop_hibernation_fast_boot" || id == "debloat_onedrive_autostart") && !_changes.Any(c => GetStr(c, "id") == id)) return false;
            if (ConvertToDictList(t.ContainsKey("applyOps") ? t["applyOps"] : null).Any(o => GetStr(o, "type") == "appx_remove"))
                return _changes.Any(c => GetStr(c, "id") == GetStr(t, "id") && GetBool(c, "appxComplete"));
            int checkedOps = 0;
            // A value equal to Windows' own (the undo's) proves nothing, as in IsTweakTouched: it only counts when a
            // current (not retired) tweak has nothing else to verify, i.e. that value is its whole purpose.
            var undo = t.ContainsKey("undoOps") ? ConvertToDictList(t["undoOps"]) : new List<Dictionary<string, object>>();
            var sameAsWindows = new List<bool>();
            foreach (var op in t.ContainsKey("applyOps") ? ConvertToDictList(t["applyOps"]) : new List<Dictionary<string, object>>())
            {
                string type = GetStr(op, "type");
                bool? matches = null;
                bool same = (type == "reg_dword" || type == "reg_sz" || type == "reg_value") && undo.Any(u => GetStr(u, "type") != "reg_delete" && GetStr(u, "hive") == GetStr(op, "hive")
                    && GetStr(u, "key").Equals(GetStr(op, "key"), StringComparison.OrdinalIgnoreCase) && GetStr(u, "name").Equals(GetStr(op, "name"), StringComparison.OrdinalIgnoreCase) && GetStr(u, "value") == GetStr(op, "value"));
                try
                {
                if (type == "reg_dword" || type == "reg_sz" || type == "reg_value" || type == "reg_delete") matches = OperationHolds(op);
                else if (type == "powercfg")
                {
                    string[] parts = GetStr(op, "args").Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                    Func<string> schemeText = activeScheme ?? (() => ReadPowercfg("/getactivescheme"));
                    if (parts.Length == 2 && parts[0].Equals("/setactive", StringComparison.OrdinalIgnoreCase) && !parts[1].Equals("scheme_current", StringComparison.OrdinalIgnoreCase))
                        matches = schemeText().IndexOf(parts[1], StringComparison.OrdinalIgnoreCase) >= 0;
                    else if (parts.Length == 5 && (parts[0].Equals("/setacvalueindex", StringComparison.OrdinalIgnoreCase) || parts[0].Equals("/setdcvalueindex", StringComparison.OrdinalIgnoreCase)))
                    {
                        string scheme = parts[1].Equals("scheme_current", StringComparison.OrdinalIgnoreCase) ? SchemeGuidPattern.Match(schemeText()).Value : parts[1];
                        matches = ReadPowerIndex(scheme, parts[2], parts[3], parts[0].Equals("/setacvalueindex", StringComparison.OrdinalIgnoreCase)) == Convert.ToInt64(parts[4], System.Globalization.CultureInfo.InvariantCulture);
                    }
                }
                }
                catch (Exception) { matches = false; } // unreadable or invalid means "not verified as active"
                if (matches == null) continue;
                if (same) { sameAsWindows.Add(matches.Value); continue; }
                checkedOps++;
                if (!matches.Value) return false;
            }
            if (checkedOps == 0 && !GetBool(t, "retired") && sameAsWindows.Count > 0) return sameAsWindows.All(m => m);
            return checkedOps > 0;
        }

        // sc config updates the SCM and the persisted Start value together, even if only the registry already matched.
        internal static string ServiceStartCommand(Dictionary<string, object> op, object data, RegistryValueKind kind)
        {
            if (DictStr(op, "hive") != "HKLM" || !DictStr(op, "name").Equals("Start", StringComparison.OrdinalIgnoreCase)) return null;
            Match service = Regex.Match(DictStr(op, "key"), @"^SYSTEM\\CurrentControlSet\\Services\\([A-Za-z0-9_.-]+)\z", RegexOptions.IgnoreCase);
            if (!service.Success) return null;
            if (kind != RegistryValueKind.DWord || (int)data < 2 || (int)data > 4) throw new InvalidDataException("Modo de inicio no permitido.");
            return "config " + service.Groups[1].Value + " start= " + ((int)data == 2 ? "auto" : (int)data == 3 ? "demand" : "disabled");
        }

        // Best effort: a service that will not stop now still stays off after a restart through its Start value.
        // ServiceController.Stop() also stops running dependents, so it is skipped when a dependent this tweak does
        // not stop itself is still running.
        private void StopServiceBestEffort(string serviceName)
        {
            try
            {
                using (var sc = new System.ServiceProcess.ServiceController(serviceName))
                {
                    if (!CanStopService(sc.Status)) return;
                    var managed = new HashSet<string>(_tweaks.Where(t => ConvertToDictList(t.ContainsKey("applyOps") ? t["applyOps"] : null).Any(o => GetStr(o, "type") == "service_stop" && GetStr(o, "name").Equals(serviceName, StringComparison.OrdinalIgnoreCase)))
                        .SelectMany(t => ConvertToDictList(t["applyOps"])).Where(o => GetStr(o, "type") == "service_stop").Select(o => GetStr(o, "name")), StringComparer.OrdinalIgnoreCase);
                    var dependents = sc.DependentServices;
                    List<string> blocking;
                    try { blocking = ActiveUnmanagedDependents(dependents.Select(d => new KeyValuePair<string, System.ServiceProcess.ServiceControllerStatus>(d.ServiceName, d.Status)), managed); }
                    finally { foreach (var dependent in dependents) dependent.Dispose(); }
                    if (blocking.Count > 0) { AppendLog("Servicio " + serviceName + ": no se detuvo ahora porque " + string.Join(", ", blocking) + " depende de él y sigue activo; el cambio de inicio se aplicará al reiniciar.", "warn", "Optimización"); return; }
                    sc.Stop();
                }
            }
            catch (Exception ex) { AppendLog("Servicio " + serviceName + ": no se pudo detener (" + ex.Message + "); el cambio de inicio se aplicará al reiniciar.", "warn", "Optimización"); }
        }

        internal static List<string> ActiveUnmanagedDependents(IEnumerable<KeyValuePair<string, System.ServiceProcess.ServiceControllerStatus>> dependents, ICollection<string> managed)
        {
            return dependents.Where(d => d.Value != System.ServiceProcess.ServiceControllerStatus.Stopped && !managed.Contains(d.Key)).Select(d => d.Key).ToList();
        }

        // Restoring must really start it: waits up to 30 s in total and throws otherwise, so the journal entry stays for a retry.
        private static void StartServiceAndWait(string serviceName)
        {
            using (var sc = new System.ServiceProcess.ServiceController(serviceName))
                StartServiceWithin(serviceName, () => { sc.Refresh(); return sc.Status; },
                    () => { if (sc.Status == System.ServiceProcess.ServiceControllerStatus.Paused) sc.Continue(); else sc.Start(); },
                    sc.WaitForStatus, TimeSpan.FromSeconds(30));
        }

        // A StopPending service is first waited to Stopped (Start() would fail on it); a StartPending one only waited
        // to Running. Both waits share one deadline. Access denied surfaces as InvalidOperationException from SCM.
        internal static void StartServiceWithin(string serviceName, Func<System.ServiceProcess.ServiceControllerStatus> status, Action start,
            Action<System.ServiceProcess.ServiceControllerStatus, TimeSpan> waitFor, TimeSpan budget)
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            Func<TimeSpan> left = () => budget > clock.Elapsed ? budget - clock.Elapsed : TimeSpan.Zero;
            try
            {
                var now = status();
                if (now == System.ServiceProcess.ServiceControllerStatus.Running) return;
                if (now == System.ServiceProcess.ServiceControllerStatus.StopPending) { waitFor(System.ServiceProcess.ServiceControllerStatus.Stopped, left()); now = status(); }
                if (now == System.ServiceProcess.ServiceControllerStatus.PausePending) { waitFor(System.ServiceProcess.ServiceControllerStatus.Paused, left()); now = status(); }
                if (now == System.ServiceProcess.ServiceControllerStatus.Stopped || now == System.ServiceProcess.ServiceControllerStatus.Paused) start();
                waitFor(System.ServiceProcess.ServiceControllerStatus.Running, left());
            }
            catch (System.ServiceProcess.TimeoutException) { throw new InvalidOperationException("el servicio " + serviceName + " no terminó de iniciarse en " + (int)budget.TotalSeconds + " s"); }
            catch (Exception ex) { if (!IsServiceMissing(ex)) throw; }
        }

        private string RunSystemToolDirect(string exeName, string arguments)
        {
            int code;
            string output = RunSystemToolDirect(exeName, arguments, out code);
            return RequireSuccessfulToolResult(exeName, code, output);
        }

        internal static string RequireSuccessfulToolResult(string tool, int exitCode, string output)
        {
            if (exitCode != 0) throw new InvalidOperationException(tool + " devolvió el código " + exitCode + (string.IsNullOrWhiteSpace(output) ? "" : ": " + LastMeaningfulLines(output, 2)));
            return output;
        }

        // Bare tool names resolve to System32 only: otherwise Windows looks next to Blackwall.exe first and a planted
        // powercfg.exe in Downloads would run as administrator. A timed-out or cancelled tool is killed, never left running.
        private string RunSystemToolDirect(string exeName, string arguments, out int exitCode, int timeoutMs = 180000)
        {
            return RunSystemToolDirect(exeName, arguments, out exitCode, timeoutMs, System.Threading.CancellationToken.None);
        }

        private void KillProcessTreeSafe(Process process)
        {
            if (process == null) return;
            try
            {
                if (process.HasExited) return;
                int pid = process.Id;
                try
                {
                    using (var killer = Process.Start(new ProcessStartInfo(SystemToolPath("taskkill.exe"), "/PID " + pid + " /T /F") { UseShellExecute = false, CreateNoWindow = true }))
                    {
                        if (killer != null) killer.WaitForExit(5000);
                    }
                }
                catch { }
                try { if (!process.HasExited) process.Kill(); } catch { }
            }
            catch { }
        }

        private string RunSystemToolDirect(string exeName, string arguments, out int exitCode, int timeoutMs, System.Threading.CancellationToken cancel)
        {
            return RunSystemToolDirect(exeName, arguments, out exitCode, timeoutMs, cancel, true);
        }

        private string RunSystemToolDirect(string exeName, string arguments, out int exitCode, int timeoutMs, System.Threading.CancellationToken cancel, bool allowCancelKill)
        {
            exitCode = -1;
            cancel.ThrowIfCancellationRequested();
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = SystemToolPath(exeName),
                    Arguments = arguments,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };
                if (Path.GetFileName(exeName).Equals("vswhere.exe", StringComparison.OrdinalIgnoreCase))
                    psi.StandardOutputEncoding = Encoding.UTF8;
                using (Process p = Process.Start(psi))
                {
                    Task<string> outTask = p.StandardOutput.ReadToEndAsync();
                    Task<string> errTask = p.StandardError.ReadToEndAsync();
                    Stopwatch watch = Stopwatch.StartNew();
                    while (!p.WaitForExit(150))
                    {
                        if (allowCancelKill && cancel.IsCancellationRequested)
                        {
                            KillProcessTreeSafe(p);
                            cancel.ThrowIfCancellationRequested();
                        }
                        if (watch.ElapsedMilliseconds >= timeoutMs)
                        {
                            if (!allowCancelKill) throw InstallerTimeout(p, timeoutMs);
                            KillProcessTreeSafe(p);
                            return "Tiempo de espera agotado. Se detuvo " + Path.GetFileName(exeName);
                        }
                    }
                    string sOut = "";
                    string sErr = "";
                    try
                    {
                        Task.WhenAll(outTask, errTask).Wait(3000);
                        if (outTask.Status == TaskStatus.RanToCompletion) sOut = outTask.Result ?? "";
                        if (errTask.Status == TaskStatus.RanToCompletion) sErr = errTask.Result ?? "";
                    }
                    catch { }
                    exitCode = p.ExitCode;
                    sOut = sOut.Trim();
                    sErr = sErr.Trim();
                    if (string.IsNullOrEmpty(sOut)) return sErr;
                    if (string.IsNullOrEmpty(sErr)) return sOut;
                    return sOut + Environment.NewLine + sErr;
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (TimeoutException) { throw; }
            catch (Exception ex)
            {
                return ex.Message;
            }
        }

        internal static string SystemToolPath(string exeName)
        {
            return Path.IsPathRooted(exeName) ? exeName : Path.Combine(Environment.SystemDirectory, exeName);
        }

        // ====================================================================
        // INSTALADOR DESATENDIDO 100% NATIVO C# (WINGET RESOLVER + HTTPS NATIVO)
        // ====================================================================
        private string ResolveWingetExecutablePath()
        {
            try
            {
                // 1. The App Installer package itself (only TrustedInstaller can write there), newest version first.
                string winApps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
                if (Directory.Exists(winApps))
                {
                    foreach (string dir in Directory.GetDirectories(winApps, "Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe").OrderByDescending(d => d, StringComparer.Ordinal))
                    {
                        string cPkg = Path.Combine(dir, "winget.exe");
                        if (File.Exists(cPkg)) return cPkg;
                    }
                }
            }
            catch (UnauthorizedAccessException) { } // Windows usually hides that folder's listing, even from administrators
            catch (IOException) { }
            // 2. The App Execution Alias in this user's profile. Never another user's folder: anyone could drop a
            // winget.exe there and Blackwall would run it as administrator.
            string alias = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\WindowsApps\winget.exe");
            return File.Exists(alias) ? alias : null;
        }

        private const long InstallerMaxBytes = 2L << 30; // 2 GB: the largest catalog installer is well under 1 GB

        internal static bool SignerMatches(Dictionary<string, object> app, string signer)
        {
            object expected;
            return signer != null && app.TryGetValue("signer", out expected) && expected != null && Convert.ToString(expected).Length > 0
                && string.Equals(signer, Convert.ToString(expected), StringComparison.Ordinal);
        }

        internal static bool ShouldUseWinget(bool installed, int workloads)
        {
            return !installed || workloads == 0;
        }

        internal static bool WingetInstallSucceeded(int code, int workloads)
        {
            return IsWingetSuccessCode(code) && (workloads == 0 || code != -1978335189);
        }

        internal static bool IsWingetSuccessCode(int code)
        {
            return code == 0 || code == -1978335189 || IsRebootRequiredExitCode(code);
        }

        internal static bool IsRebootRequiredExitCode(int code)
        {
            return code == 3010 || code == 1641
                || code == unchecked((int)0x8A150109) || code == unchecked((int)0x8A15010B);
        }

        internal static int GetInstallTimeoutMs(Dictionary<string, object> app, bool forWinget)
        {
            if (app != null && app.ContainsKey("installTimeoutMin"))
            {
                int mins;
                if (int.TryParse(Convert.ToString(app["installTimeoutMin"]), out mins) && mins >= 1 && mins <= 60)
                    return mins * 60 * 1000;
            }
            return forWinget ? 300000 : 600000;
        }

        private static readonly Regex ValidVsWorkloadId = new Regex(@"^Microsoft\.VisualStudio\.Workload\.[A-Za-z0-9_]+$", RegexOptions.CultureInvariant);

        internal static List<string> FilterAllowedWorkloads(Dictionary<string, object> app, IEnumerable<string> selected)
        {
            var result = new List<string>();
            if (app == null || selected == null || !app.ContainsKey("workloads")) return result;
            var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var wlRaw = app["workloads"] as IEnumerable;
            if (wlRaw != null)
            {
                foreach (object obj in wlRaw)
                {
                    var d = obj as Dictionary<string, object>;
                    string wid = DictStr(d, "id");
                    if (!string.IsNullOrEmpty(wid)) allowed.Add(wid);
                }
            }
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string raw in selected)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                string id = raw.Trim();
                if (ValidVsWorkloadId.IsMatch(id) && allowed.Contains(id) && seen.Add(id))
                    result.Add(id);
            }
            return result;
        }

        internal static string BuildDirectInstallerArgs(Dictionary<string, object> app, IEnumerable<string> selectedWorkloads)
        {
            string baseArgs = DictStr(app, "silentArgs");
            var allowed = FilterAllowedWorkloads(app, selectedWorkloads);
            if (allowed.Count == 0) return baseArgs;
            var sb = new StringBuilder();
            if (!string.IsNullOrWhiteSpace(baseArgs)) sb.Append(baseArgs.Trim());
            sb.Append(" --includeRecommended");
            foreach (string wl in allowed)
                sb.Append(" --add ").Append(wl);
            return sb.ToString().Trim();
        }

        private string RunVsWhere(string arguments)
        {
            string tool = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                @"Microsoft Visual Studio\Installer\vswhere.exe");
            if (!File.Exists(tool)) throw new FileNotFoundException("No se encontró vswhere.exe para comprobar Visual Studio.");
            int code;
            string output = RunSystemToolDirect(tool, arguments, out code, 30000);
            if (code != 0) throw new InvalidOperationException("No se pudo consultar Visual Studio con vswhere (" + code + ").");
            return output;
        }

        internal static Dictionary<string, object> FindVsInstance(Dictionary<string, object> app, Func<string, string> vswhere,
            Dictionary<string, object> expected, IEnumerable<string> workloads)
        {
            var id = Regex.Match(DictStr(app, "id"), @"^vs_(2022|2026)_(community|professional|enterprise)\z");
            if (!id.Success) throw new InvalidDataException("Edición de Visual Studio desconocida.");
            int major = id.Groups[1].Value == "2022" ? 17 : 18;
            string edition = id.Groups[2].Value;
            string product = "Microsoft.VisualStudio.Product." + char.ToUpperInvariant(edition[0]) + edition.Substring(1);
            string query = "-products " + product + " -version \"[" + major + ".0," + (major + 1) + ".0)\" -format json -utf8";
            if (expected != null)
            {
                var required = FilterAllowedWorkloads(app, workloads);
                if (required.Count == 0) throw new InvalidDataException("Faltan las cargas de trabajo solicitadas.");
                query += " -requires " + string.Join(" ", required);
            }
            var found = new JavaScriptSerializer().Deserialize<List<Dictionary<string, object>>>(vswhere(query));
            var matches = new List<Dictionary<string, object>>();
            foreach (var instance in found ?? new List<Dictionary<string, object>>())
            {
                Version version;
                string path = DictStr(instance, "installationPath"), channel = DictStr(instance, "channelId");
                if (!string.Equals(DictStr(instance, "productId"), product, StringComparison.OrdinalIgnoreCase)
                    || !Version.TryParse(DictStr(instance, "installationVersion"), out version) || version.Major != major
                    || string.IsNullOrWhiteSpace(DictStr(instance, "instanceId")) || !Regex.IsMatch(channel, @"^[A-Za-z0-9_.-]+\z")
                    || !Regex.IsMatch(path, @"^[A-Za-z]:\\[^""\r\n]+\z") || path.EndsWith("\\")) continue;
                if (expected != null && new[] { "instanceId", "installationPath", "channelId" }.Any(key =>
                    !string.Equals(DictStr(instance, key), DictStr(expected, key), StringComparison.OrdinalIgnoreCase))) continue;
                matches.Add(instance);
            }
            if (matches.Count != 1) throw new InvalidOperationException(expected == null
                ? "No se pudo identificar una única instalación de Visual Studio para esta edición y versión."
                : "Visual Studio no confirmó las cargas solicitadas en la instalación seleccionada.");
            return matches[0];
        }

        internal static string BuildVsModifyArgs(Dictionary<string, object> app, Dictionary<string, object> instance, IEnumerable<string> workloads)
        {
            return "modify --installPath \"" + DictStr(instance, "installationPath") + "\" --channelId \""
                + DictStr(instance, "channelId") + "\" " + BuildDirectInstallerArgs(app, workloads);
        }

        private static string BuildWingetActionArgs(string verb, Dictionary<string, object> app, IEnumerable<string> selectedWorkloads)
        {
            string wgId = DictStr(app, "wingetId");
            string args = verb + " --id \"" + wgId + "\" --exact --source winget --silent --accept-package-agreements --accept-source-agreements --disable-interactivity";
            var allowed = FilterAllowedWorkloads(app, selectedWorkloads);
            if (allowed.Count > 0)
            {
                string overrideArgs = BuildDirectInstallerArgs(app, allowed).Replace("\"", "\\\"");
                args += " --override \"" + overrideArgs + "\"";
            }
            return args;
        }

        internal static string BuildWingetInstallArgs(Dictionary<string, object> app, IEnumerable<string> selectedWorkloads)
        {
            return BuildWingetActionArgs("install", app, selectedWorkloads);
        }

        internal static string BuildWingetUpgradeArgs(Dictionary<string, object> app, IEnumerable<string> selectedWorkloads)
        {
            return BuildWingetActionArgs("upgrade", app, selectedWorkloads);
        }

        internal static string FormatSmbiosMemoryType(int typeCode)
        {
            switch (typeCode)
            {
                case 20: return "DDR";
                case 21: return "DDR2";
                case 24: return "DDR3";
                case 26: return "DDR4";
                case 27: return "LPDDR";
                case 28: return "LPDDR2";
                case 29: return "LPDDR3";
                case 30: return "LPDDR4";
                case 34: return "DDR5";
                case 35: return "LPDDR5";
                default: return "Sin especificar";
            }
        }

        internal static string ProcessorArchitectureName(int architecture)
        {
            switch (architecture)
            {
                case 0: return "x86";
                case 5: return "ARM";
                case 6: return "IA64";
                case 9: return "x64 (AMD64 / Intel 64)";
                case 12: return "ARM64";
                default: return "Sin especificar";
            }
        }

        internal static bool IsSolderedFormFactor(int formFactor)
        {
            return formFactor == 13 || formFactor == 14 || formFactor == 21 || formFactor == 22;
        }

        internal static string FormatChannelMode(int stickCount, bool soldered)
        {
            if (soldered) return stickCount > 1 ? "Memoria soldada (" + stickCount + " módulos/canales)" : "Memoria soldada";
            if (stickCount >= 4) return "Multi-canal (" + stickCount + " módulos)";
            if (stickCount == 3) return "Multi-canal asimétrico (3 módulos)";
            if (stickCount == 2) return "Dual Channel (2 módulos)";
            if (stickCount == 1) return "Single Channel (1 módulo)";
            return "Sin datos";
        }

        internal const int MsiBusyExitCode = 1618;
        internal const int MsiFatalExitCode = 1603;
        internal const int MsiBusyMaxRetries = 3;
        internal const int MsiBusyRetryDelayMs = 4000;

        internal static string BuildMsiArguments(string targetFile, string silentArgs, string logFile)
        {
            string args = "/i \"" + targetFile + "\"";
            if (!string.IsNullOrWhiteSpace(silentArgs)) args += " " + silentArgs.Trim();
            if (!string.IsNullOrWhiteSpace(logFile)) args += " /l*v \"" + logFile + "\"";
            return args;
        }

        internal static int RunMsiWithRetry(Func<int, int> runAttempt, System.Threading.CancellationToken cancel, int maxRetries = MsiBusyMaxRetries, int delayMs = MsiBusyRetryDelayMs, Action<int, int> onRetry = null)
        {
            cancel.ThrowIfCancellationRequested();
            int attempt = 0;
            int code = runAttempt(attempt);
            while (code == MsiBusyExitCode && attempt < maxRetries)
            {
                cancel.ThrowIfCancellationRequested();
                attempt++;
                if (onRetry != null) onRetry(attempt, maxRetries);
                if (delayMs > 0 && cancel.WaitHandle.WaitOne(delayMs))
                    cancel.ThrowIfCancellationRequested();
                code = runAttempt(attempt);
            }
            return code;
        }

        internal static List<string> ParseWingetUpgradeFailures(string output)
        {
            var failures = new List<string>();
            if (string.IsNullOrWhiteSpace(output)) return failures;
            string currentApp = null;
            string currentKey = null;
            var packageOrder = new List<string>();
            var packageLabels = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var packageErrors = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            var globalErrors = new List<string>();
            var seenGlobal = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            string[] lines = output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string raw in lines)
            {
                string line = raw.Trim();
                if (line.Length == 0) continue;
                var foundMatch = Regex.Match(line, @"^(?:\(\d+/\d+\)\s+)?(?:Found|Se encontró)\s+(.+?)(?:\s+\[([^\]]+)\])?(?:\s+(?:Version|Versión)\s+\S+)?$", RegexOptions.IgnoreCase);
                if (foundMatch.Success)
                {
                    string appName = foundMatch.Groups[1].Value.Trim();
                    string appId = foundMatch.Groups[2].Success ? foundMatch.Groups[2].Value.Trim() : "";
                    currentApp = string.IsNullOrEmpty(appId) ? appName : appName + " [" + appId + "]";
                    currentKey = string.IsNullOrEmpty(appId) ? appName : appId;
                    continue;
                }
                string lower = line.ToLowerInvariant();
                if (lower.Contains("successfully installed") || lower.Contains("instalado correctamente")
                    || lower.Contains("no applicable upgrade found") || lower.Contains("no available upgrade found")
                    || lower.Contains("no se encontró ninguna actualización") || lower.Contains("no se encontraron actualizaciones")
                    || Regex.IsMatch(lower, @"\b0x8a15(?:002b|0109|010b)\b")
                    || Regex.IsMatch(lower, @"(?:exit code|código(?: de salida)?)\s*:?\s*(?:3010|1641)\b"))
                {
                    currentApp = null;
                    currentKey = null;
                    continue;
                }

                bool isGlobalError = lower.Contains("failed when searching source")
                    || lower.Contains("failed in attempting to update the source")
                    || lower.Contains("an unexpected error occurred while executing")
                    || lower.Contains("error al buscar en el origen")
                    || lower.Contains("error al actualizar el origen")
                    || lower.Contains("no internet connection")
                    || lower.Contains("sin conexión a internet");

                bool hasWingetHresult = Regex.IsMatch(lower, @"\b0x8a15[0-9a-f]{4}\b") && !lower.Contains("0x8a15002b");
                bool isPackageFailure = lower.Contains("installer failed with exit code")
                    || lower.Contains("installer failed")
                    || lower.Contains("error del instalador")
                    || lower.Contains("el instalador falló con el código")
                    || lower.Contains("installer hash does not match")
                    || lower.Contains("hash mismatch")
                    || lower.Contains("no coincide el hash")
                    || lower.Contains("el hash del instalador no coincide")
                    || lower.Contains("download failed")
                    || lower.Contains("failed to download")
                    || lower.Contains("error downloading")
                    || lower.Contains("error al descargar")
                    || lower.Contains("falló la descarga")
                    || lower.Contains("cannot be upgraded")
                    || lower.Contains("no se puede actualizar")
                    || lower.Contains("package cannot be upgraded")
                    || lower.Contains("access is denied")
                    || lower.Contains("acceso denegado")
                    || hasWingetHresult;

                if (!isGlobalError && !isPackageFailure) continue;

                if (isGlobalError || currentKey == null)
                {
                    if (seenGlobal.Add(line)) globalErrors.Add(line);
                    continue;
                }

                List<string> reasons;
                if (!packageErrors.TryGetValue(currentKey, out reasons))
                {
                    reasons = new List<string>();
                    packageErrors[currentKey] = reasons;
                    packageLabels[currentKey] = currentApp;
                    packageOrder.Add(currentKey);
                }
                if (!reasons.Any(r => string.Equals(r, line, StringComparison.OrdinalIgnoreCase)))
                    reasons.Add(line);
            }

            foreach (string key in packageOrder)
                failures.Add(packageLabels[key] + ": " + string.Join(" · ", packageErrors[key]));
            foreach (string err in globalErrors)
                failures.Add("Error global de WinGet: " + err);
            return failures;
        }

        private void CancelSoftwareOperation()
        {
            var cts = _softwareCancel;
            if (cts == null) return;
            try { cts.Cancel(); } catch (ObjectDisposedException) { }
            RunOnUi(() =>
            {
                if (_cancelSoftwareButton != null) _cancelSoftwareButton.IsEnabled = false;
                SetStatus(_softwareInstallerRunning ? "Instalador en curso… se detendrá al terminar esta app" : "Cancelando operación de software…", "Software");
            });
        }

        private TimeoutException InstallerTimeout(Process process, int timeoutMs)
        {
            // Keep a separate handle while the caller unwinds and disposes its Process.
            try { _timedOutInstaller = Process.GetProcessById(process.Id); }
            catch (ArgumentException) { }
            return new TimeoutException("El instalador superó el tiempo de espera de " + timeoutMs / 60000 + " min. No se iniciará otra instalación mientras siga en ejecución.");
        }

        private bool InstallerStillRunning()
        {
            var installer = _timedOutInstaller;
            if (installer == null) return false;
            if (installer.HasExited) { installer.Dispose(); _timedOutInstaller = null; return false; }
            SetStatus("El instalador anterior sigue en ejecución", "Espera a que termine");
            return true;
        }

        private void CleanupSoftwareOnWindowClose()
        {
            CancelSoftwareOperation();
            var installer = _timedOutInstaller;
            if (installer != null) installer.Dispose();
            Task dl = _activeSoftwareDownloadTask;
            if (dl != null && !dl.IsCompleted)
            {
                try { dl.Wait(1500); } catch { }
            }
            string dlFile = _activeSoftwareDownloadFile;
            if (!string.IsNullOrEmpty(dlFile))
            {
                try { if (File.Exists(dlFile)) File.Delete(dlFile); } catch { }
            }
        }

        private void SetSoftwareInstallerRunning(bool running)
        {
            _softwareInstallerRunning = running;
            UpdateSoftwareCancelButton(_softwareCancel != null);
        }

        private void UpdateSoftwareCancelButton(bool active)
        {
            RunOnUi(() =>
            {
                foreach (var btn in _appInstallButtons)
                {
                    if (btn != null) btn.IsEnabled = !active;
                }
                UpdateSoftwareBatchBar();
                if (_cancelSoftwareButton == null) return;
                _cancelSoftwareButton.Visibility = active ? Visibility.Visible : Visibility.Collapsed;
                if (active && _softwareInstallerRunning)
                {
                    _cancelSoftwareButton.IsEnabled = false;
                    _cancelSoftwareButton.Content = "Instalador en curso…";
                    _cancelSoftwareButton.ToolTip = "No se puede cancelar mientras se ejecuta el instalador";
                }
                else
                {
                    _cancelSoftwareButton.Content = "Cancelar";
                    _cancelSoftwareButton.ToolTip = "Cancelar la descarga o instalación de software en curso";
                    _cancelSoftwareButton.IsEnabled = active && _softwareCancel != null && !_softwareCancel.IsCancellationRequested;
                }
            });
        }

        private async Task<bool> InstallSingleAppAsync(Dictionary<string, object> app)
        {
            if (InstallerStillRunning()) return false;
            if (_softwareCancel != null)
            {
                SetStatus("Ya hay una operación de software en curso.", "Software");
                return false;
            }
            using (var cts = new System.Threading.CancellationTokenSource())
            {
                _softwareCancel = cts;
                _softwareInstallerRunning = false;
                UpdateSoftwareCancelButton(true);
                try
                {
                    return await InstallSingleAppCoreAsync(app, true, cts.Token);
                }
                catch (OperationCanceledException)
                {
                    SetStatus("▲ Instalación cancelada por el usuario", "Cancelado");
                    return false;
                }
                finally
                {
                    if (Object.ReferenceEquals(_softwareCancel, cts))
                    {
                        _softwareCancel = null;
                        _softwareInstallerRunning = false;
                        UpdateSoftwareCancelButton(false);
                    }
                }
            }
        }

        private async Task<bool> InstallSingleAppCoreAsync(Dictionary<string, object> app, bool refreshAfter, System.Threading.CancellationToken cancel)
        {
            cancel.ThrowIfCancellationRequested();
            string id = GetStr(app, "id");
            string name = GetStr(app, "name");
            string wgId = GetStr(app, "wingetId");
            string fbUrl = GetStr(app, "fallbackUrl");
            string ext = GetStr(app, "installerExt");
            if (string.IsNullOrEmpty(ext)) ext = fbUrl.EndsWith(".msi", StringComparison.OrdinalIgnoreCase) ? ".msi" : ".exe";
            HashSet<string> chosenWorkloadsSet;
            var chosenWorkloads = _selectedWorkloads.TryGetValue(id, out chosenWorkloadsSet) && chosenWorkloadsSet != null
                ? FilterAllowedWorkloads(app, chosenWorkloadsSet)
                : new List<string>();
            string effectiveSilentArgs = BuildDirectInstallerArgs(app, chosenWorkloads);
            string wingetInstallArgs = BuildWingetInstallArgs(app, chosenWorkloads);
            string wingetUpgradeArgs = BuildWingetUpgradeArgs(app, chosenWorkloads);
            bool alreadyInstalled = _installedApps.ContainsKey(id) && GetBool(_installedApps[id], "installed");
            int wingetTimeoutMs = GetInstallTimeoutMs(app, true);
            int directTimeoutMs = GetInstallTimeoutMs(app, false);

            bool installedOk = false;
            if (_sessionAccount != null && GetBool(app, "perUser"))
            {
                AppendLog(name + " se instala solo para la cuenta que lo ejecuta, y Blackwall se abrió con otra cuenta: no se instaló. Instálalo desde tu cuenta.", "warn", "Instalación");
                SetStatus("▲ " + name + " no se instaló: se instalaría en otra cuenta", "Consulta Actividad");
                return false;
            }
            var activity = BeginOperation((alreadyInstalled ? "Actualizar · " : "Instalar · ") + name, "Instalación", 3);

            try
            {
                Dictionary<string, object> vsInstance = null;
                if (!ShouldUseWinget(alreadyInstalled, chosenWorkloads.Count))
                {
                    vsInstance = await Task.Run(() => FindVsInstance(app, RunVsWhere, null, null), cancel);
                    effectiveSilentArgs = BuildVsModifyArgs(app, vsInstance, chosenWorkloads);
                }
                else
                {
                    cancel.ThrowIfCancellationRequested();
                    string wingetPath = ResolveWingetExecutablePath();
                    if (!string.IsNullOrEmpty(wingetPath))
                    {
                        Func<string, string, int> runWinget = (actionLabel, cmdArgs) =>
                        {
                            SetStatus(actionLabel + " " + name + " mediante WinGet nativo...", wgId);
                            StepOperation(activity, "WinGet · " + wgId);
                            SetSoftwareInstallerRunning(true);
                            try
                            {
                                int code;
                                string sOut = RunSystemToolDirect(wingetPath, cmdArgs, out code, wingetTimeoutMs, cancel, false);
                                if (!string.IsNullOrWhiteSpace(sOut)) AppendLog(LastMeaningfulLines(sOut, 3), "WINGET");
                                return code;
                            }
                            finally
                            {
                                SetSoftwareInstallerRunning(false);
                            }
                        };

                        int exitCode = -1;
                        if (alreadyInstalled)
                        {
                            exitCode = await Task.Run(() => runWinget("Actualizando", wingetUpgradeArgs), cancel);
                            if (!IsWingetSuccessCode(exitCode))
                            {
                                AppendLog("WinGet upgrade devolvió " + exitCode + "; reintentando instalación directa de última versión vía WinGet.", "info", "Instalación");
                                exitCode = await Task.Run(() => runWinget("Instalando", wingetInstallArgs), cancel);
                            }
                        }
                        else
                        {
                            exitCode = await Task.Run(() => runWinget("Instalando", wingetInstallArgs), cancel);
                        }

                        if (WingetInstallSucceeded(exitCode, chosenWorkloads.Count))
                        {
                            installedOk = true;
                            if (IsRebootRequiredExitCode(exitCode))
                                AppendLog(name + " necesita reiniciar Windows para terminar la instalación.", "warn", "Instalación");
                            StepOperation(activity, "WinGet terminó correctamente", true, false);
                        }
                        else
                        {
                            AppendLog("WinGet devolvió el código " + exitCode + (string.IsNullOrEmpty(fbUrl) ? "." : "; se usa la descarga directa del fabricante."), "FALLBACK");
                        }
                    }
                    else
                    {
                        AppendLog("WinGet no está disponible" + (string.IsNullOrEmpty(fbUrl) ? "." : "; se usa la descarga directa del fabricante."), "FALLBACK");
                    }
                }

                // Paso 2: Motor de Descarga Directa HTTPS Nativa C# (.NET WebClient sin PowerShell ni bloqueos de Antivirus)
                if (!installedOk && !string.IsNullOrEmpty(fbUrl))
                {
                    cancel.ThrowIfCancellationRequested();
                    string targetFile = null;
                    string downloadFolder = null;
                    string msiLogFile = null;
                    bool keepMsiLog = false;
                    try
                    {
                        string pkgFolder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Blackwall\Packages");
                        Directory.CreateDirectory(pkgFolder);
                        OtaInstaller.RejectReparse(pkgFolder);
                        downloadFolder = Path.Combine(pkgFolder, Guid.NewGuid().ToString("N"));
                        Directory.CreateDirectory(downloadFolder);
                        OtaInstaller.RejectReparse(downloadFolder);
                        targetFile = Path.Combine(downloadFolder, "Setup_" + id + ext);

                        SetStatus("Descargando instalador oficial de " + name + " (HTTPS directo)...", "0%");
                        StepOperation(activity, "Descargando desde " + new Uri(fbUrl).Host);

                        // The same transport as updates: HTTPS only (also after redirects), a size cap and a time limit.
                        int lastPercent = -1;
                        _activeSoftwareDownloadFile = targetFile;
                        Task downloadTask = OtaDownload.Fetch(fbUrl, targetFile, InstallerMaxBytes, 0, (bytes, total) =>
                        {
                            int percent = total > 0 ? (int)(bytes * 100 / total) : -1;
                            if (percent == lastPercent) return;
                            lastPercent = percent;
                            string mb = Math.Round(bytes / (1024.0 * 1024.0), 1) + " MB";
                            SetStatus("Descargando " + name + (percent >= 0 ? ": " + percent + " %" : "") + " (" + mb + ")", percent >= 0 ? percent + "%" : mb);
                            StepOperation(activity, "Descargando " + (percent >= 0 ? percent + " % " : "") + "(" + mb + ")", false, false);
                        }, cancel, 15 * 60 * 1000);
                        _activeSoftwareDownloadTask = downloadTask;
                        try
                        {
                            await downloadTask;
                        }
                        finally
                        {
                            _activeSoftwareDownloadTask = null;
                            _activeSoftwareDownloadFile = null;
                        }

                        cancel.ThrowIfCancellationRequested();
                        bool msi = ext.Equals(".msi", StringComparison.OrdinalIgnoreCase);
                        if (msi)
                        {
                            string msiLogDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Blackwall\Logs");
                            Directory.CreateDirectory(msiLogDir);
                            msiLogFile = Path.Combine(msiLogDir, "msi-" + id + "-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".log");
                        }

                        int installerCode;
                        // Held open (others may read, nobody may change or replace it) from the signature check until the
                        // installer has finished: what runs as administrator is exactly the file that was checked.
                        OtaInstaller.RejectReparse(targetFile);
                        using (var held = new FileStream(targetFile, FileMode.Open, FileAccess.Read, FileShare.Read))
                        {
                            // A download is only run as administrator when Windows trusts its publisher signature.
                            StepOperation(activity, "Comprobando la firma digital del instalador");
                            if (!await Task.Run(() => Authenticode.IsTrusted(targetFile), cancel))
                                throw new InvalidDataException("el instalador descargado no tiene una firma digital válida y no se ejecutó");
                            // Any valid signature is not enough: it must be the publisher the catalog names for this app.
                            string signer = await Task.Run(() => Authenticode.SignerName(targetFile), cancel);
                            if (!SignerMatches(app, signer))
                                throw new InvalidDataException("el instalador está firmado por «" + (signer ?? "nadie") + "», no por «" + GetStr(app, "signer") + "»; no se ejecutó");

                            SetStatus("Ejecutando el instalador de " + name + " en modo silencioso", effectiveSilentArgs);
                            StepOperation(activity, "Ejecutando el instalador oficial en modo silencioso");

                            installerCode = await Task.Run(() =>
                            {
                                Func<int, int> runProcess = attempt =>
                                {
                                    cancel.ThrowIfCancellationRequested();
                                    string procFile = msi ? SystemToolPath("msiexec.exe") : targetFile;
                                    string procArgs = msi ? BuildMsiArguments(targetFile, effectiveSilentArgs, msiLogFile) : effectiveSilentArgs;
                                    SetSoftwareInstallerRunning(true);
                                    try
                                    {
                                        // ShellExecute so an installer that needs elevation can still ask for it.
                                        // Never taskkill msiexec or EXE setups mid-install: MSI continues in the service and EXE setups leave half-installed state.
                                        using (Process p = Process.Start(new ProcessStartInfo(procFile, procArgs) { UseShellExecute = true }))
                                        {
                                            Stopwatch watch = Stopwatch.StartNew();
                                            while (!p.WaitForExit(200))
                                            {
                                                if (watch.ElapsedMilliseconds >= directTimeoutMs)
                                                    throw InstallerTimeout(p, directTimeoutMs);
                                            }
                                            return p.ExitCode;
                                        }
                                    }
                                    finally
                                    {
                                        SetSoftwareInstallerRunning(false);
                                    }
                                };
                                if (!msi) return runProcess(0);
                                return RunMsiWithRetry(runProcess, cancel, MsiBusyMaxRetries, MsiBusyRetryDelayMs, (retry, max) =>
                                {
                                    AppendLog("Windows Installer está ocupado con otra instalación (código 1618). Reintentando " + name + " (" + retry + "/" + max + ")…", "warn", "Instalación");
                                    SetStatus("Esperando a que termine otro instalador de Windows (" + retry + "/" + max + ")…", "MSI 1618");
                                    StepOperation(activity, "MSI ocupado (1618) · reintento " + retry + "/" + max, false, false);
                                });
                            }, cancel);
                        }

                        // 3010 / 1641: installed, restart required or started.
                        if (msi && installerCode == MsiFatalExitCode)
                        {
                            keepMsiLog = true;
                            AppendLog("Error fatal de Windows Installer (1603) al instalar " + name + ". Log de diagnóstico MSI: " + msiLogFile, "error", "Instalación");
                            throw new InvalidOperationException("el instalador MSI falló con código 1603 (consulta el log: " + msiLogFile + ")");
                        }
                        if (installerCode != 0 && installerCode != 3010 && installerCode != 1641) throw new InvalidOperationException("el instalador terminó con el código " + installerCode);
                        if (installerCode != 0) AppendLog(name + " necesita reiniciar Windows para terminar la instalación.", "warn", "Instalación");
                        if (vsInstance != null)
                            await Task.Run(() => FindVsInstance(app, RunVsWhere, vsInstance, chosenWorkloads), cancel);
                        installedOk = true;
                    }
                    catch (OperationCanceledException)
                    {
                        throw;
                    }
                    catch (TimeoutException) { throw; }
                    catch (Exception ex)
                    {
                        AppendLog("Error en descarga/instalación de " + name + ": " + ex.Message, "error", "Instalación");
                        SetStatus("✕ Error al instalar " + name, "Error");
                    }
                    finally
                    {
                        try
                        {
                            if (targetFile != null && File.Exists(targetFile)) { OtaInstaller.RejectReparse(targetFile); File.Delete(targetFile); }
                            if (downloadFolder != null) Directory.Delete(downloadFolder);
                        }
                        catch (IOException) { }
                        catch (UnauthorizedAccessException) { }
                        catch (InvalidDataException) { }
                        if (!keepMsiLog && !string.IsNullOrEmpty(msiLogFile)) { try { if (File.Exists(msiLogFile)) File.Delete(msiLogFile); } catch (IOException) { } catch (UnauthorizedAccessException) { } }
                    }
                }

                if (!installedOk && string.IsNullOrEmpty(fbUrl))
                {
                    AppendLog(name + " solo se instala mediante WinGet. Asegúrate de tener WinGet (Instalador de aplicación de Microsoft Store) actualizado e inténtalo de nuevo.", "warn", "Instalación");
                    SetStatus("✕ No se pudo instalar " + name + " (solo disponible por WinGet)", "Consulta Actividad");
                }
                CompleteOperation(activity, installedOk, name + (installedOk ? ": instalado" : ": no se pudo instalar"));
                if (installedOk)
                {
                    RunOnUi(() =>
                    {
                        if (_selectedApps.Remove(id))
                            SyncAppSelectionVisuals(new[] { id });
                    });
                }
                if (refreshAfter) await RefreshInstalledAppsNativeAsync();
                if (installedOk)
                {
                    SetStatus("● " + name + " instalado correctamente", "Listo");
                }
                return installedOk;
            }
            catch (TimeoutException ex)
            {
                CompleteOperation(activity, false, name + ": " + ex.Message);
                throw;
            }
            catch (OperationCanceledException)
            {
                AppendLog("Instalación de " + name + " cancelada por el usuario.", "warn", "Instalación");
                CompleteOperation(activity, false, name + ": cancelado");
                throw;
            }
        }

        private async Task InstallSelectedAppsBatchAsync()
        {
            if (InstallerStillRunning()) return;
            if (_softwareCancel != null)
            {
                SetStatus("Ya hay una operación de software en curso.", "Software");
                return;
            }
            var chosen = _apps.Where(a => _selectedApps.Contains(GetStr(a, "id"))).ToList();
            if (chosen.Count == 0)
            {
                SetStatus("Selecciona al menos una aplicación primero", "Software");
                return;
            }
            using (var cts = new System.Threading.CancellationTokenSource())
            {
                _softwareCancel = cts;
                _softwareInstallerRunning = false;
                UpdateSoftwareCancelButton(true);
                var activity = BeginOperation("Instalar " + chosen.Count + " aplicaciones", "Instalación", chosen.Count);
                int okCount = 0;
                int failCount = 0;
                bool cancelled = false;
                try
                {
                    for (int i = 0; i < chosen.Count; i++)
                    {
                        if (cts.Token.IsCancellationRequested) { cancelled = true; break; }
                        StepOperation(activity, GetStr(chosen[i], "name"), true, false);
                        if (await InstallSingleAppCoreAsync(chosen[i], false, cts.Token)) okCount++;
                        else failCount++;
                    }
                }
                catch (TimeoutException ex)
                {
                    CompleteOperation(activity, false, "Lote interrumpido. " + ex.Message);
                    throw;
                }
                catch (OperationCanceledException)
                {
                    cancelled = true;
                }
                finally
                {
                    if (Object.ReferenceEquals(_softwareCancel, cts))
                    {
                        _softwareCancel = null;
                        _softwareInstallerRunning = false;
                        UpdateSoftwareCancelButton(false);
                    }
                }
                await RefreshInstalledAppsNativeAsync();
                string summary;
                if (cancelled)
                {
                    summary = "Lote cancelado (" + okCount + " instaladas" + (failCount > 0 ? " · " + failCount + " con error" : "") + ")";
                    AppendLog(summary, "warn", "Instalación");
                }
                else
                {
                    summary = failCount == 0
                        ? "Se instalaron " + okCount + " aplicaciones"
                        : okCount + " instaladas · " + failCount + " con error";
                }
                CompleteOperation(activity, !cancelled && failCount == 0, summary);
                SetStatus((!cancelled && failCount == 0 ? "● " : "▲ ") + summary, (!cancelled && failCount == 0) ? "Listo" : "Consulta Actividad");
            }
        }

        private const string CrossAccountUpgradeWarning = "Blackwall se abrió con otra cuenta. Abre Blackwall desde tu cuenta para evitar actualizar las aplicaciones personales del administrador.";

        private async Task UpgradeAllAppsAsync()
        {
            if (_sessionAccount != null)
            {
                SetStatus("Actualizar todo no está disponible", CrossAccountUpgradeWarning);
                return;
            }
            if (InstallerStillRunning()) return;
            if (_softwareCancel != null)
            {
                SetStatus("Ya hay una operación de software en curso.", "Software");
                return;
            }
            string wingetPath = ResolveWingetExecutablePath();
            if (string.IsNullOrEmpty(wingetPath))
            {
                AppendLog("WinGet no está presente en este equipo. Selecciona las aplicaciones de la lista para instalarlas por Descarga HTTPS Directa.", "WARN");
                SetStatus("▲ WinGet no está disponible en este equipo", "Consulta Actividad");
                return;
            }
            using (var cts = new System.Threading.CancellationTokenSource())
            {
                _softwareCancel = cts;
                _softwareInstallerRunning = false;
                UpdateSoftwareCancelButton(true);
                SetStatus("Actualizando todas las apps del PC (winget upgrade --all --silent)...", "WinGet Nativo");
                bool upToDate = false;
                bool cancelled = false;
                List<string> upgradeFailures = null;
                bool updated = false;
                try
                {
                    updated = await RunOperationAsync("Actualizar todas las aplicaciones", "Instalación", op => Task.Run(() =>
                    {
                        cts.Token.ThrowIfCancellationRequested();
                        StepOperation(op, "WinGet · upgrade --all");
                        int code;
                        string res;
                        SetSoftwareInstallerRunning(true);
                        try
                        {
                            res = RunSystemToolDirect(wingetPath, "upgrade --all --source winget --include-unknown --silent --accept-package-agreements --accept-source-agreements --disable-interactivity", out code, 1800000, cts.Token, false);
                        }
                        finally
                        {
                            SetSoftwareInstallerRunning(false);
                        }
                        if (!string.IsNullOrWhiteSpace(res)) AppendLog(LastMeaningfulLines(res, 5), "WINGET");
                        var failures = ParseWingetUpgradeFailures(res);
                        if (failures.Count > 0)
                        {
                            upgradeFailures = failures;
                            AppendLog("Resumen de fallos al actualizar (" + failures.Count + "):\n• " + string.Join("\n• ", failures), "error", "Instalación");
                            string brief = failures.Count == 1
                                ? failures[0]
                                : failures.Count + " apps fallaron: " + string.Join("; ", failures.Take(2)) + (failures.Count > 2 ? "; …" : "");
                            throw new InvalidOperationException("No se pudieron actualizar todas las apps (" + brief + ")");
                        }
                        if (!IsWingetSuccessCode(code))
                        {
                            string tail = string.IsNullOrWhiteSpace(res) ? "" : " — " + LastMeaningfulLines(res, 2);
                            throw new InvalidOperationException("WinGet devolvió el código " + code + tail);
                        }
                        if (code == -1978335189)
                        {
                            upToDate = true;
                            AppendLog("Todas las aplicaciones ya están en la última versión.", "WINGET");
                            return "Todas las aplicaciones ya están al día";
                        }
                        return "Aplicaciones actualizadas";
                    }, cts.Token));
                }
                catch (OperationCanceledException)
                {
                    cancelled = true;
                    AppendLog("Actualización masiva cancelada por el usuario.", "warn", "Instalación");
                }
                finally
                {
                    if (Object.ReferenceEquals(_softwareCancel, cts))
                    {
                        _softwareCancel = null;
                        _softwareInstallerRunning = false;
                        UpdateSoftwareCancelButton(false);
                    }
                }
                await RefreshInstalledAppsNativeAsync();
                if (cancelled) SetStatus("▲ Actualización masiva cancelada por el usuario", "Cancelado");
                else if (upgradeFailures != null && upgradeFailures.Count > 0)
                    SetStatus("▲ Actualizar todo terminó con " + upgradeFailures.Count + " fallo(s): " + string.Join("; ", upgradeFailures.Take(2)), "Consulta Actividad");
                else if (updated) SetStatus(upToDate ? "● Todas las aplicaciones ya están al día" : "● Todas las aplicaciones actualizadas", "Listo");
            }
        }

        // ====================================================================
        // PUNTOS DE RESTAURACIÓN NATIVOS WMI (SIN POWERSHELL)
        // ====================================================================
        private uint InvokeSystemRestore(string drive)
        {
            try
            {
                using (var sr = new ManagementClass(new ManagementScope("\\\\localhost\\root\\default"), new ManagementPath("SystemRestore"), new ObjectGetOptions()))
                {
                    ManagementBaseObject inParams = sr.GetMethodParameters("Enable");
                    inParams["Drive"] = drive;
                    return Convert.ToUInt32(sr.InvokeMethod("Enable", inParams, null)["ReturnValue"]);
                }
            }
            catch (Exception) { return uint.MaxValue; }
        }


        // Instance enumeration (not a projected WQL query), as Microsoft's own samples list restore points.
        // VSS can take well over 5 s to answer right after a snapshot.
        private List<Dictionary<string, object>> ListRestorePoints()
        {
            var list = new List<Dictionary<string, object>>();
            var options = new EnumerationOptions { Timeout = TimeSpan.FromSeconds(90) };
            using (var restore = new ManagementClass(new ManagementScope("\\\\.\\root\\default"), new ManagementPath("SystemRestore"), null))
            using (var instances = restore.GetInstances(options))
            {
                foreach (ManagementObject point in instances)
                    using (point)
                    {
                        var row = new Dictionary<string, object>();
                        foreach (string name in new[] { "SequenceNumber", "Description", "CreationTime" })
                            if (point[name] != null) row[name] = point[name];
                        list.Add(row);
                    }
            }
            return list;
        }

        // Every restore point is a VSS shadow copy of the system volume: a second, independent proof that the
        // point exists, used because the SystemRestore list has been seen to lag behind what rstrui shows.
        private List<KeyValuePair<string, DateTime>> SystemShadowCopies()
        {
            string drive = Path.GetPathRoot(Environment.SystemDirectory).TrimEnd('\\');
            string volume = GetWmiStr(QueryFirstWmi("root\\CIMV2", "SELECT DeviceID FROM Win32_Volume WHERE DriveLetter='" + drive + "'", true), "DeviceID", "");
            var shadows = new List<KeyValuePair<string, DateTime>>();
            foreach (var shadow in QueryAllWmi("root\\CIMV2", "SELECT ID, InstallDate, VolumeName FROM Win32_ShadowCopy", true, 60))
            {
                if (volume.Length > 0 && !string.Equals(GetWmiStr(shadow, "VolumeName", ""), volume, StringComparison.OrdinalIgnoreCase)) continue;
                string installed = GetWmiStr(shadow, "InstallDate", "");
                if (installed.Length == 0) continue;
                shadows.Add(new KeyValuePair<string, DateTime>(GetWmiStr(shadow, "ID", ""), ManagementDateTimeConverter.ToDateTime(installed)));
            }
            return shadows;
        }

        private string _restorePointStatus = "none";

        // Publish results on the UI thread, including checks started by Ceito and background reads.
        private void SetRestorePointState(Dictionary<string, object> record, string status, string ceitoStatus)
        {
            if (_restorePointRecord == record && _restorePointStatus == status && _ceitoRestoreStatus == ceitoStatus) return;
            _restorePointRecord = record;
            _restorePointStatus = status;
            _ceitoRestoreStatus = ceitoStatus;
            _cachedPages.Remove("hardware");
            _cachedPages.Remove("safety");
        }

        private async Task<string> VerifyRestorePointAsync(bool fromCeito = false)
        {
            var record = _restorePointRecord;
            string status;
            try { status = await _checkRestorePoint(); }
            catch (Exception) { status = "none"; }
            // A slow check of the previous point must not overwrite a newly created point.
            if (record != _restorePointRecord) return _restorePointStatus;
            bool wizard = _activeTab == "ceito" && (fromCeito || _ceitoRestoreStatus != null);
            bool changed = _restorePointStatus != status;
            SetRestorePointState(record, status, wizard ? status : null);
            // The user may have returned to a cached page while Ceito was checking.
            if (changed && !_readTasks.ContainsKey("safety") &&
                ((_activeTab == "hardware" && _hardware != null) || _activeTab == "safety")) RenderCurrentTab();
            return status;
        }

        private Task<string> CheckRecordedRestorePointAsync()
        {
            var record = _restorePointRecord;
            return Task.Run(() => CheckRecordedRestorePoint(record));
        }

        // "ok" only while Windows still has the point Blackwall verified (in its list or as its shadow copy);
        // "deleted" when both are gone.
        private string CheckRecordedRestorePoint(Dictionary<string, object> record)
        {
            if (!IsAdministrator()) return "unavailable";
            if (record == null) return "none";
            // An unreadable list is not "needs admin": offering to create one surfaces the real error.
            try
            {
                long sequence = Convert.ToInt64(record["sequence"]);
                string shadow = GetStr(record, "shadowId");
                bool listed = ListRestorePoints().Any(p => GetWmiLong(p, "SequenceNumber", -1) == sequence);
                bool snapshot = shadow.Length > 0 && SystemShadowCopies().Any(s => string.Equals(s.Key, shadow, StringComparison.OrdinalIgnoreCase));
                return listed || snapshot ? "ok" : "deleted";
            }
            catch (Exception) { return "none"; }
        }

        private async Task<string> CreateVerifiedRestorePointAsync()
        {
            Dictionary<string, object> record = null;
            string error = await Task.Run(() =>
            {
                try { return CreateVerifiedRestorePointCore(out record); }
                catch (Exception ex) { return "No se pudo crear o comprobar el punto de restauración: " + ex.Message; }
            });
            if (error != null) { AppendLog(error, "warn", "Seguridad"); return error; }
            SetRestorePointState(record, "ok", null);
            try { SaveJournal(); }
            catch (Exception ex) { return "El punto de restauración se creó, pero no se pudo guardar su registro: " + ex.Message; }
            AppendLog("Punto de restauración " + RestorePointSummary() + " creado y verificado en Windows.", "SAFETY");
            return null;
        }

        // The 24 h creation limit is lifted just for this call and restored afterwards with its original type.
        // Success is never Windows' word alone: the new point must show up in its list (by our unique description)
        // or as a new shadow copy of the system volume. Returns null on success, otherwise the reason shown.
        private string CreateVerifiedRestorePointCore(out Dictionary<string, object> record)
        {
            record = null;
            if (!IsAdministrator()) return "Abre Blackwall como administrador para crear puntos de restauración.";
            string drive = Path.GetPathRoot(Environment.SystemDirectory);
            string description = "Blackwall · antes de optimizar · " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " · " + Guid.NewGuid().ToString("N").Substring(0, 6);
            var listedBefore = new HashSet<long>(ListRestorePoints().Select(p => GetWmiLong(p, "SequenceNumber", -1)));
            var shadowsBefore = new HashSet<string>(SystemShadowCopies().Select(s => s.Key), StringComparer.OrdinalIgnoreCase);
            DateTime started = DateTime.Now.AddSeconds(-5);
            const string limitKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore";
            object limit = null;
            RegistryValueKind limitKind = RegistryValueKind.DWord;
            using (var k = Registry.LocalMachine.OpenSubKey(limitKey))
                if (k != null && (limit = k.GetValue("SystemRestorePointCreationFrequency")) != null) limitKind = k.GetValueKind("SystemRestorePointCreationFrequency");
            int code;
            long sequence;
            try
            {
                using (var k = Registry.LocalMachine.CreateSubKey(limitKey)) k.SetValue("SystemRestorePointCreationFrequency", 0, RegistryValueKind.DWord);
                code = RestorePointApi.Create(description, out sequence);
                // 1058: System Protection is off on the Windows drive, which the dialog said Blackwall turns on.
                if (code == 1058 && InvokeSystemRestore(drive) == 0) code = RestorePointApi.Create(description, out sequence);
            }
            finally
            {
                using (var k = Registry.LocalMachine.CreateSubKey(limitKey))
                {
                    if (limit == null) k.DeleteValue("SystemRestorePointCreationFrequency", false);
                    else k.SetValue("SystemRestorePointCreationFrequency", limit, limitKind);
                }
            }
            if (code != 0) return "Windows no creó el punto de restauración (" + new System.ComponentModel.Win32Exception(code).Message + ", código " + code + "). Comprueba que la protección del sistema esté activada en " + drive.TrimEnd('\\') + " y que haya espacio libre.";

            // Windows may publish the point a little later: look again for up to 30 s, never create another one.
            for (int attempt = 0; attempt < 15; attempt++)
            {
                if (attempt > 0) System.Threading.Thread.Sleep(2000);
                var listed = ListRestorePoints().FirstOrDefault(p => GetWmiStr(p, "Description", "") == description
                    || (GetWmiLong(p, "SequenceNumber", -1) == sequence && !listedBefore.Contains(sequence)));
                var shadow = SystemShadowCopies().Where(s => !shadowsBefore.Contains(s.Key) && s.Value >= started).OrderByDescending(s => s.Value).FirstOrDefault();
                if (listed == null && shadow.Key == null) continue;
                record = new Dictionary<string, object>
                {
                    { "sequence", listed != null ? GetWmiLong(listed, "SequenceNumber", sequence) : sequence },
                    { "description", description },
                    { "created", listed != null ? FormatWmiDate(GetWmiStr(listed, "CreationTime", "")) : shadow.Value.ToString("dd/MM/yyyy HH:mm") },
                    { "shadowId", shadow.Key ?? "" }
                };
                if (shadow.Key == null)
                {
                    // Listed but its shadow copy not identified yet: take the newest one created since we started.
                    var any = SystemShadowCopies().Where(s => s.Value >= started).OrderByDescending(s => s.Value).FirstOrDefault();
                    record["shadowId"] = any.Key ?? "";
                }
                return null;
            }
            return "Windows aceptó crear el punto #" + sequence + ", pero no aparece en su lista ni como copia de seguridad del disco tras 30 segundos. No se aplicará ningún cambio; vuelve a intentarlo o revisa la protección del sistema.";
        }

        private string RestorePointSummary()
        {
            return _restorePointRecord == null ? "Sin punto verificado" : "#" + GetStr(_restorePointRecord, "sequence") + " · " + GetStr(_restorePointRecord, "created");
        }

        private async Task CreateRestorePointNowAsync()
        {
            if (!TryBeginSystemChange("Crear punto de restauración")) return;
            try { await CreateRestorePointNowCoreAsync(); }
            finally { EndSystemChange(); }
        }

        private async Task CreateRestorePointNowCoreAsync()
        {
            SetStatus("Creando punto de restauración…", "Puede tardar hasta un minuto");
            var activity = BeginOperation("Crear punto de restauración", "Seguridad", 0);
            string error = await CreateVerifiedRestorePointAsync();
            CompleteOperation(activity, error == null, error ?? "Punto de restauración " + RestorePointSummary() + " verificado");
            if (error == null) SetStatus("● Punto de restauración verificado", RestorePointSummary());
            else { AppendLog(error, "WARN"); SetStatus("▲ " + error, "Aviso"); }
            await RefreshRestorePointsNativeAsync();
        }

        // Changes only start once the user saw what will change and Windows lists a verified restore point.
        private async Task<List<Dictionary<string, object>>> ConfirmApplyAsync(string label, List<Dictionary<string, object>> tweaks)
        {
            bool needsPreview = tweaks.Count > 1 || tweaks.Any(IsRiskyTweak);
            var chosen = needsPreview ? ShowApplyPreviewDialog(label, tweaks) : tweaks;
            if (chosen == null || chosen.Count == 0) return null;
            return await EnsureRestorePointAsync() ? chosen : null;
        }

        // "Activo" does not mean Blackwall applied it: with no saved values, reverting writes the catalog's values
        // over whatever the user has, so it is spelled out first (and journaled, so it can still be undone).
        private bool ConfirmCatalogRevert(Dictionary<string, object> t)
        {
            string title = GetStr(t, "shortTitle"); if (string.IsNullOrEmpty(title)) title = GetStr(t, "title");
            StackPanel body;
            WrapPanel actions;
            Window dialog = CreateAppDialog("Restablecer «" + title + "»", 520, out body, out actions);
            body.Children.Add(DialogText("Blackwall no tiene guardados los valores que había antes de este ajuste (se aplicó con otra herramienta o con una versión anterior). Revertirlo escribe los valores del catálogo, que pueden no ser los tuyos:", TextPrimary, 12.5));
            var list = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
            foreach (var op in ConvertToDictList(t.ContainsKey("undoOps") ? t["undoOps"] : null))
                list.Children.Add(new TextBlock { Text = "• " + DescribeTweakOperation(op), Foreground = TextSecondary, FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 1, 0, 1) });
            body.Children.Add(list);
            body.Children.Add(DialogText("Antes se guardarán los valores actuales, así que podrás deshacerlo con «Revertir todo».", TextSecondary, 12));
            bool confirmed = false;
            AddDialogButton(actions, "Cancelar", false).Click += (s, e) => dialog.Close();
            AddDialogButton(actions, "Restablecer", true).Click += (s, e) => { confirmed = true; dialog.Close(); };
            ShowAppDialog(dialog);
            return confirmed;
        }

        private bool IsRiskyTweak(Dictionary<string, object> t)
        {
            string risk = GetStr(t, "riskLevel");
            return risk == "medium" || risk == "high";
        }

        private Task<bool> EnsureRestorePointAsync() { return _ensureRestorePoint(); }

        private async Task<bool> EnsureRestorePointCoreAsync()
        {
            string status = await VerifyRestorePointAsync();
            return status == "ok" || ShowRestorePointDialog(status);
        }

        // A point that disappeared (System Protection off, disk cleanup, quota) is demanded again right away.
        private async Task WatchRestorePointAsync()
        {
            if (_restorePointRecord == null || _restorePointDialogOpen) return;
            _lastRestorePointWatch = DateTime.UtcNow;
            string status = await VerifyRestorePointAsync();
            if (status == "deleted" && IsVisible && _otaDialog == null) ShowRestorePointDialog(status);
        }

        private Window CreateAppDialog(string title, double width, out StackPanel body, out WrapPanel actions)
        {
            var dialog = new Window { Title = title, Width = Math.Min(width, SystemParameters.WorkArea.Width - 32), SizeToContent = SizeToContent.Height, MaxHeight = SystemParameters.WorkArea.Height - 40, WindowStyle = WindowStyle.None, ResizeMode = ResizeMode.NoResize, Owner = IsLoaded ? this : null, WindowStartupLocation = IsLoaded ? WindowStartupLocation.CenterOwner : WindowStartupLocation.CenterScreen, ShowInTaskbar = false, Background = BgApp, Foreground = TextPrimary, FontFamily = FontFamily, Icon = Icon };
            WindowChrome.SetWindowChrome(dialog, new WindowChrome { CaptionHeight = 0, CornerRadius = new CornerRadius(18), GlassFrameThickness = new Thickness(0), ResizeBorderThickness = new Thickness(0) });
            dialog.Resources = Resources;
            KeyboardNavigation.SetTabNavigation(dialog, KeyboardNavigationMode.Cycle);
            dialog.PreviewKeyDown += (s, e) => { if (e.Key == Key.Escape) { dialog.Close(); e.Handled = true; } };
            body = new StackPanel { Margin = new Thickness(28, 24, 28, 16) };
            body.Children.Add(new TextBlock { Text = title, Foreground = TextPrimary, FontSize = 18, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) });
            actions = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right };
            var layout = new DockPanel();
            var footer = new Border { Background = BgSidebar, BorderBrush = BorderSubtle, BorderThickness = new Thickness(0, 1, 0, 0), Padding = new Thickness(28, 14, 28, 14), Child = actions };
            DockPanel.SetDock(footer, Dock.Bottom);
            layout.Children.Add(footer);
            layout.Children.Add(body);
            var frame = new Border { Background = BgApp, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(18), Child = layout };
            frame.SetResourceReference(Border.BorderBrushProperty, "MaterialEdge");
            dialog.Content = frame;
            return dialog;
        }

        private Button AddDialogButton(WrapPanel actions, string text, bool primary)
        {
            Button button = CreateStyledButton(text, primary);
            button.Margin = new Thickness(8, 0, 0, 0);
            actions.Children.Add(button);
            return button;
        }

        private void ShowAppDialog(Window dialog)
        {
            IInputElement previousFocus = Keyboard.FocusedElement;
            SetModalBackdrop(true);
            try { dialog.ShowDialog(); }
            finally { SetModalBackdrop(false); if (previousFocus != null) Keyboard.Focus(previousFocus); }
        }

        private TextBlock DialogText(string text, Brush color, double size = 13)
        {
            return new TextBlock { Text = text, Foreground = color, FontSize = size, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) };
        }

        // Returns true once Windows lists a new, verified point; nothing is applied otherwise.
        private bool ShowRestorePointDialog(string status)
        {
            if (_restorePointDialogOpen) return false;
            StackPanel body;
            WrapPanel actions;
            Window dialog = CreateAppDialog(status == "deleted" ? "Se borró el punto de restauración" : status == "unavailable" ? "Se necesitan permisos de administrador" : "Primero, un punto de restauración", 480, out body, out actions);
            body.Children.Add(DialogText(status == "deleted"
                ? "El punto de restauración que Blackwall verificó ya no está en Windows. Crea uno nuevo antes de seguir cambiando el sistema."
                : status == "unavailable"
                    ? "Blackwall solo cambia el sistema con un punto de restauración verificado, y para crearlo y comprobarlo necesita abrirse como administrador."
                    : "Antes de cambiar el sistema, Blackwall crea un punto de restauración y comprueba que Windows lo guardó.", TextPrimary));
            if (status != "unavailable") body.Children.Add(DialogText("Si la protección del sistema está desactivada en la unidad del sistema, Blackwall la activará para poder crearlo.", TextSecondary, 12));
            TextBlock message = DialogText("", TextSecondary, 12);
            message.Visibility = Visibility.Collapsed;
            body.Children.Add(message);
            var bar = new ProgressBar { Height = 5, IsIndeterminate = true, Foreground = CyberCyanBrush, Background = BgElevated, Visibility = Visibility.Collapsed, Margin = new Thickness(0, 0, 0, 6) };
            body.Children.Add(bar);
            Button later = AddDialogButton(actions, "Ahora no", false);
            Button create = AddDialogButton(actions, status == "unavailable" ? "Abrir como administrador" : "Crear y verificar", true);
            bool busy = false, ready = false;
            dialog.Closing += (s, e) => e.Cancel = busy;
            later.Click += (s, e) => dialog.Close();
            create.Click += async (s, e) =>
            {
                if (status == "unavailable") { dialog.Close(); RelaunchAsAdministrator(); return; }
                busy = true; create.IsEnabled = later.IsEnabled = false;
                bar.Visibility = Visibility.Visible; message.Visibility = Visibility.Visible; message.Foreground = TextSecondary;
                message.Text = "Creando el punto de restauración… puede tardar hasta un minuto.";
                string error = await CreateVerifiedRestorePointAsync();
                busy = false; create.IsEnabled = later.IsEnabled = true; bar.Visibility = Visibility.Collapsed;
                if (error != null) { message.Text = error; message.Foreground = RiskHighText; create.Content = "Reintentar"; return; }
                ready = true;
                dialog.Close();
            };
            dialog.Loaded += (s, e) => create.Focus();
            _restorePointDialogOpen = true;
            try { ShowAppDialog(dialog); }
            finally { _restorePointDialogOpen = false; }
            if (ready) { SetStatus("● Punto de restauración verificado", RestorePointSummary()); var refresh = RefreshRestorePointsNativeAsync(); }
            return ready;
        }

        // Lists exactly what will change. Risky items start unticked and need an explicit acknowledgement.
        internal Window CreateApplyPreviewDialog(string label, List<Dictionary<string, object>> tweaks, Action<List<Dictionary<string, object>>> onApply)
        {
            StackPanel body;
            WrapPanel actions;
            Window dialog = CreateAppDialog(label, 580, out body, out actions);
            var pending = tweaks.Where(t => !(_tweakStates.ContainsKey(GetStr(t, "id")) && _tweakStates[GetStr(t, "id")])).ToList();
            int already = tweaks.Count - pending.Count;
            body.Children.Add(DialogText("Revisa qué se va a cambiar; no se aplica nada hasta que confirmes. Antes se comprobará el punto de restauración y Blackwall guardará tus valores actuales para poder revertirlo todo." + (already > 0 ? " " + already + (already == 1 ? " ajuste ya estaba aplicado y se omite." : " ajustes ya estaban aplicados y se omiten.") : ""), TextSecondary, 12.5));
            var list = new StackPanel();
            var boxes = new List<KeyValuePair<CheckBox, Dictionary<string, object>>>();
            foreach (var t in pending)
            {
                string risk = GetStr(t, "riskLevel");
                string title = GetStr(t, "shortTitle"); if (string.IsNullOrEmpty(title)) title = GetStr(t, "title");
                string summary = GetStr(t, "summary"); if (string.IsNullOrEmpty(summary)) summary = GetStr(t, "description");
                string warning = TweakWarning(t);
                var row = new StackPanel { Margin = new Thickness(0, 0, 0, 12) };
                var box = new CheckBox { IsChecked = !IsRiskyTweak(t), Foreground = TextPrimary, Content = new TextBlock { Text = title, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap } };
                System.Windows.Automation.AutomationProperties.SetName(box, title);
                row.Children.Add(box);
                var detail = new StackPanel { Margin = new Thickness(22, 2, 0, 0) };
                detail.Children.Add(new TextBlock { Text = summary, Foreground = TextSecondary, FontSize = 12, TextWrapping = TextWrapping.Wrap });
                if (TouchesPowerPlan(t))
                    detail.Children.Add(new TextBlock { Text = "⚡ Cambia el plan de energía: antes se guarda una copia completa de tus planes", Foreground = TextSecondary, FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 3, 0, 0) });
                if (IsRiskyTweak(t) || !string.IsNullOrEmpty(warning))
                    detail.Children.Add(new TextBlock { Text = (risk == "high" ? "⚠ Riesgo alto: " : "⚠ Precaución: ") + (string.IsNullOrEmpty(warning) ? "puede cambiar cómo funcionan algunas partes de Windows." : warning), Foreground = risk == "high" ? RiskHighText : RiskMedText, FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 3, 0, 0) });
                if ((GetStr(t, "affects") + " " + warning).IndexOf("reinici", StringComparison.OrdinalIgnoreCase) >= 0)
                    detail.Children.Add(new TextBlock { Text = "↻ Requiere reiniciar", Foreground = RiskMedText, FontSize = 12, Margin = new Thickness(0, 3, 0, 0) });
                row.Children.Add(detail);
                list.Children.Add(row);
                boxes.Add(new KeyValuePair<CheckBox, Dictionary<string, object>>(box, t));
            }
            if (pending.Count == 0) list.Children.Add(DialogText("Todos los ajustes de este perfil ya están aplicados.", TextPrimary));
            body.Children.Add(new ScrollViewer { Content = list, MaxHeight = Math.Max(220, SystemParameters.WorkArea.Height - 360), VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled });
            var acknowledge = new CheckBox { Foreground = TextPrimary, Content = new TextBlock { Text = "Entiendo los riesgos de los cambios marcados con ⚠ y quiero aplicarlos", TextWrapping = TextWrapping.Wrap } };
            var riskBox = new Border { Background = RiskHighBg, CornerRadius = new CornerRadius(8), Padding = new Thickness(12, 10, 12, 10), Margin = new Thickness(0, 6, 0, 0), Child = acknowledge, Visibility = Visibility.Collapsed };
            body.Children.Add(riskBox);
            Button cancel = AddDialogButton(actions, "Cancelar", false);
            Button apply = AddDialogButton(actions, "Aplicar", true);
            Action refresh = () =>
            {
                int count = boxes.Count(b => b.Key.IsChecked == true);
                bool risky = boxes.Any(b => b.Key.IsChecked == true && IsRiskyTweak(b.Value));
                riskBox.Visibility = risky ? Visibility.Visible : Visibility.Collapsed;
                apply.Content = count == 1 ? "Aplicar 1 cambio" : "Aplicar " + count + " cambios";
                apply.IsEnabled = count > 0 && (!risky || acknowledge.IsChecked == true);
            };
            foreach (var b in boxes) { b.Key.Checked += (s, e) => refresh(); b.Key.Unchecked += (s, e) => refresh(); }
            acknowledge.Checked += (s, e) => refresh(); acknowledge.Unchecked += (s, e) => refresh();
            cancel.Click += (s, e) => dialog.Close();
            apply.Click += (s, e) => { onApply(boxes.Where(b => b.Key.IsChecked == true).Select(b => b.Value).ToList()); dialog.Close(); };
            dialog.Loaded += (s, e) => (apply.IsEnabled ? apply : cancel).Focus();
            refresh();
            return dialog;
        }

        private List<Dictionary<string, object>> ShowApplyPreviewDialog(string label, List<Dictionary<string, object>> tweaks)
        {
            List<Dictionary<string, object>> chosen = null;
            ShowAppDialog(CreateApplyPreviewDialog(label, tweaks, selection => chosen = selection));
            return chosen;
        }

        // Undoes every journaled change, newest first, back to the values Windows had before Blackwall touched them.
        private async Task RevertAllChangesAsync()
        {
            if (!TryBeginSystemChange("Revertir todo (valores guardados)")) return;
            try { await ConfirmAndRevertAllAsync(); }
            finally { EndSystemChange(); }
        }

        private async Task ConfirmAndRevertAllAsync()
        {
            if (_changes.Count == 0) { SetStatus("No hay cambios de Blackwall que revertir", "Listo"); return; }
            StackPanel body;
            WrapPanel actions;
            Window dialog = CreateAppDialog("Revertir todos los cambios", 520, out body, out actions);
            body.Children.Add(DialogText("Se restaurarán los valores que Windows tenía antes de cada cambio de Blackwall, del más reciente al más antiguo. No hace falta el punto de restauración. Algunos cambios terminan de deshacerse al reiniciar.", TextSecondary, 12.5));
            var list = new StackPanel();
            foreach (var change in _changes.AsEnumerable().Reverse())
                list.Children.Add(new TextBlock { Text = GetStr(change, "at") + "  ·  " + GetStr(change, "title"), Foreground = TextPrimary, FontSize = 12.5, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 2, 0, 2) });
            body.Children.Add(new ScrollViewer { Content = list, MaxHeight = Math.Max(200, SystemParameters.WorkArea.Height - 380), VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
            bool confirmed = false;
            AddDialogButton(actions, "Cancelar", false).Click += (s, e) => dialog.Close();
            Button revert = AddDialogButton(actions, "Revertir " + _changes.Count + (_changes.Count == 1 ? " cambio" : " cambios"), true);
            revert.Click += (s, e) => { confirmed = true; dialog.Close(); };
            ShowAppDialog(dialog);
            if (!confirmed) return;
            await RevertAllRecordedChangesAsync();
        }

        internal Task RevertAllRecordedChangesAsync() { return RevertRecordedChangesAsync(c => true); }

        internal async Task RevertRecordedChangesAsync(Func<Dictionary<string, object>, bool> include)
        {
            if (await RestoreRecordedChangesAsync(include)) await _restartExplorer();
        }

        private async Task<bool> RestoreRecordedChangesAsync(Func<Dictionary<string, object>, bool> include)
        {
            bool restartExplorer = false;
            var ordered = _changes.AsEnumerable().Reverse().Where(include).ToList();
            var activity = BeginOperation("Revertir todos los cambios", "Optimización", ordered.Count);
            var failed = new List<string>();
            var blocked = new HashSet<string>();
            int reverted = 0, held = 0;
            foreach (var change in ordered)
            {
                string title = GetStr(change, "title");
                var targets = ConvertToDictList(change["restoreOps"]).Select(RestoreTarget).Where(t => t != null).ToList();
                if (_sessionAccount != null && TouchesUserHive(change))
                {
                    failed.Add(title);
                    targets.ForEach(t => blocked.Add(t));
                    AppendLog(title + ": no se revirtió porque Blackwall se abrió con otra cuenta.", "warn", "Optimización");
                    continue;
                }
                // An older entry holds the values from *before* a change that could not be undone: replaying it on
                // top would lose the original for good, so it waits in the journal. Unrelated entries still revert.
                if (targets.Any(blocked.Contains)) { held++; AppendLog(title + ": en espera, toca un valor que no se pudo revertir", "warn", "Optimización"); continue; }
                StepOperation(activity, title, true, false);
                string error = await Task.Run(() =>
                {
                    string first = null;
                    foreach (var op in StartServicesLast(ConvertToDictList(change["restoreOps"])))
                    {
                        try { RunTweakOperation(op); LogOperation("REVERTIR TODO", GetStr(change, "id"), op, null); }
                        catch (Exception ex) { LogOperation("REVERTIR TODO", GetStr(change, "id"), op, ex); if (!GetBool(op, "allowFailure") && first == null) first = DescribeTweakOperation(op) + ": " + ex.Message; }
                    }
                    return first;
                });
                if (error != null) { failed.Add(title); targets.ForEach(t => blocked.Add(t)); AppendLog(title + ": " + error, "ERROR"); continue; }
                _changes.Remove(change);
                if (ExplorerShellTweaks.Contains(GetStr(change, "id").Split('#')[0])) restartExplorer = true;
                reverted++;
                // Saved after every entry: a crash halfway never replays an already reverted change.
                try { SaveJournal(); } catch (Exception ex) { AppendLog("No se pudo actualizar el registro de cambios: " + ex.Message, "warn", "Seguridad"); }
            }
            string summary = reverted + " de " + ordered.Count + " cambios revertidos" + (failed.Count > 0 ? " · no se pudo revertir: " + string.Join(", ", failed) + (held > 0 ? " · " + held + " en espera para no perder sus valores originales" : "") + "; revisa Actividad" : "");
            CompleteOperation(activity, failed.Count == 0, summary);
            SetStatus((failed.Count == 0 ? "● " : "▲ ") + summary, failed.Count == 0 ? "Listo" : "Consulta la consola");
            await RefreshTweaksAfterChangeAsync();
            if (CurrentModuleKey() != "tweaks") RenderCurrentTab();
            return restartExplorer;
        }

        // ====================================================================
        // HELPERS NATIVOS WMI Y REGISTRO
        // ====================================================================
        private Dictionary<string, object> QueryFirstWmi(string ns, string query, bool required = false)
        {
            var all = QueryAllWmi(ns, query, required);
            return all.Count > 0 ? all[0] : new Dictionary<string, object>();
        }

        private List<Dictionary<string, object>> QueryAllWmi(string ns, string query, bool required = false, int timeoutSeconds = 0)
        {
            var list = new List<Dictionary<string, object>>();
            try
            {
                var opts = new EnumerationOptions { ReturnImmediately = true, Rewindable = false, Timeout = TimeSpan.FromSeconds(timeoutSeconds > 0 ? timeoutSeconds : required ? 5 : 2) };
                using (var searcher = new ManagementObjectSearcher(new ManagementScope(ns), new ObjectQuery(query), opts))
                using (var results = searcher.Get())
                {
                    foreach (ManagementObject mo in results)
                    {
                        var d = new Dictionary<string, object>();
                        foreach (PropertyData prop in mo.Properties)
                        {
                            if (prop.Value != null) d[prop.Name] = prop.Value;
                        }
                        list.Add(d);
                    }
                }
            }
            catch (Exception ex)
            {
                if (required) throw new InvalidOperationException("No se pudo consultar WMI (" + ns + "). " + ex.Message, ex);
            }
            return list;
        }

        private string GetWmiStr(Dictionary<string, object> d, string k, string defVal)
        {
            return (d != null && d.ContainsKey(k) && d[k] != null) ? Convert.ToString(d[k]) : defVal;
        }

        private int GetWmiInt(Dictionary<string, object> d, string k, int defVal)
        {
            if (d != null && d.ContainsKey(k) && d[k] != null)
            {
                try { return Convert.ToInt32(d[k]); } catch { }
            }
            return defVal;
        }

        private long GetWmiLong(Dictionary<string, object> d, string k, long defVal)
        {
            if (d != null && d.ContainsKey(k) && d[k] != null)
            {
                try { return Convert.ToInt64(d[k]); } catch { }
            }
            return defVal;
        }

        private bool GetWmiBool(Dictionary<string, object> d, string k, bool defVal)
        {
            if (d != null && d.ContainsKey(k) && d[k] != null)
            {
                try { return Convert.ToBoolean(d[k]); } catch { }
            }
            return defVal;
        }

        // The facts every tweak's "requires" list is checked against. Only what Windows reports counts: an unknown
        // fact is "no", so an option is offered only when the hardware is known to support it.
        internal Dictionary<string, object> BuildCapabilities(Dictionary<string, object> hw)
        {
            bool laptop = GetBool(GetDict(hw, "chassis"), "isLaptop");
            var gpus = ConvertToDictList(hw.ContainsKey("gpus") ? hw["gpus"] : null).Where(g => GetStr(g, "kind") == "dedicated" || GetStr(g, "kind") == "integrated").ToList();
            var systemDisk = ConvertToDictList(hw.ContainsKey("storage") ? hw["storage"] : null).FirstOrDefault(d => GetBool(d, "isSystemDisk"));
            byte[] power = HardwareCaps.PowerCapabilities();
            int build;
            int.TryParse(GetStr(GetDict(hw, "osNetwork"), "buildNumber"), out build);
            // Update build revision: Microsoft gates some policies on a cumulative update, e.g. 26100.3915.
            object ubrValue = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR", null);
            int ubr = ubrValue is int ? (int)ubrValue : 0;
            return new Dictionary<string, object>
            {
                { "laptop", laptop },
                { "desktop", !laptop },
                { "battery", GetBool(GetDict(hw, "battery"), "present") },
                { "dedicatedGpu", gpus.Any(g => GetStr(g, "kind") == "dedicated") },
                { "integratedOnly", gpus.Count > 0 && gpus.All(g => GetStr(g, "kind") == "integrated") },
                { "nvidia", gpus.Any(g => GetStr(g, "vendor") == "NVIDIA") },
                { "amdGpu", gpus.Any(g => GetStr(g, "vendor") == "AMD") },
                { "intelGpu", gpus.Any(g => GetStr(g, "vendor") == "Intel") },
                { "hags", HardwareCaps.HagsSupported() == true },
                { "modernStandby", power != null && power[20] != 0 },
                { "s3", power != null && power[5] != 0 },
                { "hibernation", power != null && power[6] != 0 },
                { "systemSsd", systemDisk != null && GetStr(systemDisk, "mediaType") == "SSD" },
                { "systemHdd", systemDisk != null && GetStr(systemDisk, "mediaType") == "HDD" },
                { "win11", build >= 22000 },
                { "win10", build >= 10240 && build < 22000 },
                { "recallPolicy", build > 26100 || (build == 26100 && ubr >= 3915) },
                { "edge", AppInstalled("msedge.exe") },
                { "brave", AppInstalled("brave.exe") }
            };
        }

        // Browsers register their executable under App Paths; an uninstalled one leaves no file behind.
        private static bool AppInstalled(string exe)
        {
            string path = Convert.ToString(Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\" + exe, "", null));
            return !string.IsNullOrEmpty(path) && File.Exists(Environment.ExpandEnvironmentVariables(path.Trim('"')));
        }

        private static readonly Dictionary<string, string> RequirementNames = new Dictionary<string, string>
        {
            { "laptop", "un portátil" }, { "desktop", "un PC de escritorio" }, { "battery", "batería" },
            { "dedicatedGpu", "una GPU dedicada" }, { "integratedOnly", "solo gráficos integrados" }, { "nvidia", "una GPU NVIDIA" },
            { "amdGpu", "una GPU AMD" }, { "intelGpu", "una GPU Intel" }, { "hags", "una GPU con programación acelerada por hardware (HAGS)" },
            { "modernStandby", "Modern Standby (S0)" }, { "s3", "suspensión clásica (S3)" }, { "hibernation", "hibernación" },
            { "systemSsd", "Windows instalado en un SSD" }, { "systemHdd", "Windows instalado en un disco duro" },
            { "win11", "Windows 11" }, { "win10", "Windows 10" },
            { "recallPolicy", "Windows 11 24H2 con la actualización KB5055627 (26100.3915) o posterior" },
            { "edge", "Microsoft Edge instalado" },
            { "brave", "el navegador Brave instalado" }
        };

        // Why this PC cannot take a tweak, or null when it can. A tweak lists the facts it needs in "requires"
        // ("!fact" negates one); deviceScope must include the detected device. Unknown hardware offers nothing
        // hardware-dependent.
        internal string UnmetRequirement(Dictionary<string, object> t)
        {
            if (GetBool(t, "retired")) return "se retiró: " + GetStr(t, "retiredReason");
            var caps = _hardware == null ? null : GetDict(_hardware, "capabilities");
            if (caps == null || caps.Count == 0) return "aún no se ha identificado el equipo";
            string device = GetBool(caps, "laptop") ? "laptop" : "desktop";
            if (t.ContainsKey("deviceScope") && !ListContains(t, "deviceScope", device)) return "es solo para " + (device == "laptop" ? "PC de escritorio" : "portátiles");
            if (t.ContainsKey("osCompatibility") && !(GetBool(caps, "win11") && ListContains(t, "osCompatibility", "win11")) && !(GetBool(caps, "win10") && ListContains(t, "osCompatibility", "win10")))
                return "no es compatible con tu versión de Windows";
            object raw;
            if (!t.TryGetValue("requires", out raw) || !(raw is IEnumerable) || raw is string) return null;
            foreach (object item in (IEnumerable)raw)
            {
                string requirement = Convert.ToString(item);
                bool negate = requirement.StartsWith("!");
                string key = negate ? requirement.Substring(1) : requirement;
                string name;
                if (!RequirementNames.TryGetValue(key, out name)) return "pide una comprobación desconocida (" + key + ")";
                if (GetBool(caps, key) == negate) return (negate ? "no se aplica con " : "necesita ") + name;
            }
            return null;
        }

        internal bool TweakAvailable(Dictionary<string, object> t) { return UnmetRequirement(t) == null; }

        // Processors where a tweak applies but can backfire; shown on the card and in the confirmation dialog.
        internal static string CpuWarning(string id, string cpu, int cores, int threads)
        {
            cpu = cpu ?? "";
            // Intel hybrid (12th gen on): P-cores run two threads and E-cores one, so threads land between cores and
            // 2 × cores; Core Ultra is always hybrid, even without Hyper-Threading. With Hyper-Threading off
            // (threads == cores) a 12th–14th gen part is hybrid when it has more than 6 cores.
            // shortcut: P-core-only parts top out at 6 cores (i5-12400/12600), so a hybrid with HT off and ≤ 6 cores (i3-1215U) is missed; read the model table if that matters.
            bool hybrid = cpu.IndexOf("Intel", StringComparison.OrdinalIgnoreCase) >= 0
                && (Regex.IsMatch(cpu, @"Core\s*(\(TM\))?\s*Ultra", RegexOptions.IgnoreCase) || (cores > 0 && threads > cores && threads < 2 * cores)
                    || (cores > 6 && threads == cores && Regex.IsMatch(cpu, @"\b1[234]th\s+Gen\b", RegexOptions.IgnoreCase)));
            // Every Ryzen 9 X3D (7900X3D, 7950X3D, 7945HX3D, 9900X3D, 9950X3D) has two CCDs and only one carries the 3D V-Cache.
            bool dualCcdX3d = Regex.IsMatch(cpu, @"Ryzen\s+9\s+(PRO\s+)?\d{4}[A-Z]*X3D", RegexOptions.IgnoreCase);
            if (id == "desktop_ultimate_performance_plan" && dualCcdX3d)
                return "Tu Ryzen 9 X3D tiene dos CCD: el driver de AMD lleva los juegos al CCD con 3D V-Cache apoyándose en el plan Equilibrado, y Máximo rendimiento puede empeorar los FPS. AMD recomienda Equilibrado.";
            if (id == "desktop_ultimate_performance_plan" && hybrid)
                return "Tu Intel combina núcleos P y E: este plan sube el consumo y la temperatura sin garantizar más FPS, porque Windows ya reparte los hilos entre ambos tipos de núcleo.";
            if (id == "ceito_power_throttling_off" && hybrid)
                return "Tu Intel combina núcleos P y E: Power Throttling ayuda a Windows a enviar las tareas en segundo plano a los núcleos de eficiencia. Desactivarlo probablemente deje más trabajo en los núcleos P, con más consumo y calor.";
            return null;
        }

        private string CpuWarningFor(Dictionary<string, object> t)
        {
            var cpu = _hardware == null ? null : GetDict(_hardware, "cpu");
            return cpu == null ? null : CpuWarning(GetStr(t, "id"), GetStr(cpu, "name"), GetInt(cpu, "physicalCores"), GetInt(cpu, "logicalThreads"));
        }

        // The catalog's own warning plus the one for this processor, if any.
        private string TweakWarning(Dictionary<string, object> t)
        {
            return string.Join(" ", new[] { GetStr(t, "riskWarning"), CpuWarningFor(t) }.Where(s => !string.IsNullOrEmpty(s)));
        }

        private bool IsTweakOn(Dictionary<string, object> t)
        {
            bool on;
            return !IsPreference(t) && _tweakStates.TryGetValue(GetStr(t, "id"), out on) && on;
        }

        internal static bool IsPreference(Dictionary<string, object> t) { return t.ContainsKey("preference") && Equals(t["preference"], true); }
        internal static bool IsFrozen(Dictionary<string, object> t) { return t.ContainsKey("section") && Convert.ToString(t["section"]) == "ceito"; }

        // A preference is on when its "on" values are what the system holds; with none of its values present Windows
        // uses its own default, which the catalog states (defaultOn) instead of guessing "off".
        internal bool PreferenceOn(Dictionary<string, object> t, Func<string> activeScheme = null)
        {
            bool present = ConvertToDictList(t["applyOps"]).Concat(ConvertToDictList(t["undoOps"])).Any(op => CurrentValue(op) != "(no existe)");
            return present ? IsTweakActive(t, activeScheme) : GetBool(t, "defaultOn");
        }

        private bool IsActiveLeftover(Dictionary<string, object> t)
        {
            return IsTweakOn(t) && !TweakAvailable(t);
        }

        // Undoes, in one go, every active tweak this PC should not have. With no saved values the catalog's are
        // written, and each one is journaled first so Revertir todo can still undo it.
        internal async Task RevertLeftoversAsync(List<Dictionary<string, object>> leftovers)
        {
            var active = leftovers.Where(IsActiveLeftover).ToList();
            if (active.Count == 0 || !TryBeginSystemChange("Aviso: revertir ajustes que no corresponden al equipo")) return;
            try
            {
                if (!_confirmLeftoverRevert(active)) return;
                var failed = new List<string>();
                int reverted = 0;
                foreach (var t in active)
                {
                    // A refresh during confirmation or a previous undo may have invalidated this item.
                    if (!IsActiveLeftover(t)) continue;
                    try { await _executeTweakAction(t, false); reverted++; }
                    catch (Exception ex) { failed.Add(GetStr(t, "shortTitle")); AppendLog(GetStr(t, "shortTitle") + ": " + ex.Message, "ERROR"); }
                }
                await RefreshTweaksAfterChangeAsync();
                if (reverted == 0 && failed.Count == 0) return;
                SetStatus(failed.Count == 0 ? "● Revertidos " + reverted + " ajustes que no correspondían a este equipo" : "▲ No se pudieron revertir: " + string.Join(", ", failed), failed.Count == 0 ? "Reinicia para completar" : "Consulta la consola");
            }
            finally { EndSystemChange(); }
        }

        // The problem fixer: undoes everything Blackwall left on this PC, from any version. Journaled changes go
        // back to their exact earlier values first; whatever is still detected afterwards (1.4.7 and older kept no
        // journal, or only part of a tweak applied) goes back to Windows' values. Each catalog reset is journaled.
        internal async Task ResetEverythingAsync()
        {
            if (!TryBeginSystemChange("Restablecer todo lo de Blackwall")) return;
            try
            {
                if (_hardware == null || !_loadedModules.Contains("tweaks")) await RefreshTweaksStateNativeAsync();
                var detected = _tweaks.Where(IsTweakOn).ToList();
                // The power repair and startup choices are not optimizations: resetting keeps them (Revertir todo undoes them).
                Func<Dictionary<string, object>, bool> blackwallChange = IsOptimizationChange;
                int journaled = _changes.Count(blackwallChange);
                if (journaled == 0 && detected.Count == 0) { SetStatus("● No hay ajustes de Blackwall aplicados en este equipo", "Nada que restablecer"); return; }
                if (!_confirmFullReset(detected, journaled)) return;
                var activity = BeginOperation("Restablecer todo lo de Blackwall", "Optimización", 2);
                StepOperation(activity, "Valores guardados por Blackwall (" + journaled + ")");
                bool restartExplorer = journaled > 0 && await RestoreRecordedChangesAsync(blackwallChange);
                // Whatever stays journaled (a value Windows refused) is retried below through its own tweak; the
                // rest of the PC is still reset instead of stopping at the first refusal.
                if (journaled == 0) await RefreshTweaksStateNativeAsync();
                var remaining = _tweaks.Where(IsTweakOn).ToList();
                StepOperation(activity, "Ajustes detectados sin valores guardados (" + remaining.Count + ")");
                var errors = new Dictionary<string, string>();
                var journalBefore = new HashSet<Dictionary<string, object>>(_changes);
                foreach (var t in remaining)
                {
                    try
                    {
                        if (_sessionAccount != null && TouchesUserHive(t)) throw new InvalidOperationException("Blackwall se abrió con otra cuenta.");
                        await _executeTweakAction(t, false);
                        if (ExplorerShellTweaks.Contains(GetStr(t, "id"))) restartExplorer = true;
                    }
                    catch (Exception ex) { errors[GetStr(t, "id")] = ex.Message; AppendLog(GetStr(t, "shortTitle") + ": " + ex.Message, "ERROR"); }
                }
                if (remaining.Count > 0) await RefreshTweaksAfterChangeAsync();
                if (restartExplorer) await _restartExplorer();
                // Those catalog resets were journaled only so a crash halfway could be undone. Once a tweak is back
                // on Windows' values its entry would keep the red link counting it (and a second click would replay
                // Blackwall's values first), so it goes; an entry whose reset failed stays to keep the old values.
                int discarded = _changes.RemoveAll(c => !journalBefore.Contains(c) && GetStr(c, "id").EndsWith("#restablecer")
                    && !_tweaks.Any(t => GetStr(t, "id") + "#restablecer" == GetStr(c, "id") && IsTweakOn(t)));
                try { SaveJournal(); } catch (Exception ex) { AppendLog("No se pudo actualizar el registro de cambios: " + ex.Message, "warn", "Seguridad"); }

                Func<Dictionary<string, object>, string> name = t => GetStr(t, "shortTitle").Length > 0 ? GetStr(t, "shortTitle") : GetStr(t, "title");
                var done = detected.Where(t => !IsTweakOn(t)).Select(name).ToList();
                string powerError = null;
                if (_repairPowerOnReset)
                {
                    _repairPowerOnReset = false;
                    if (!await EnsureRestorePointAsync()) powerError = "no se creó el punto de restauración";
                    else try { done.Add("Plan de energía: Equilibrado nuevo activo; copia de tus planes en " + await RepairPowerPlanCoreAsync()); }
                        catch (Exception ex) { powerError = ex.Message; }
                }
                var notDone = _tweaks.Where(IsTweakOn).Select(t => new KeyValuePair<string, string>(name(t),
                    errors.ContainsKey(GetStr(t, "id")) ? errors[GetStr(t, "id")] : "Sigue detectado. Reinicia Windows y pulsa «Revisar estados»; si continúa, revisa registro-cambios.log")).ToList();
                notDone.AddRange(_changes.Where(blackwallChange).Where(c => !_tweaks.Any(t => GetStr(t, "id") == GetStr(c, "id").Split('#')[0] && IsTweakOn(t)))
                    .Select(c => new KeyValuePair<string, string>(GetStr(c, "title"), "Windows no dejó restaurar el valor guardado; sigue en el registro de cambios para reintentarlo")));
                if (powerError != null) notDone.Add(new KeyValuePair<string, string>("Reparar plan de energía", powerError));
                string summary = notDone.Count == 0 ? "Todo lo de Blackwall está restablecido. Reinicia Windows para completarlo." : done.Count + " restablecidos · " + notDone.Count + " no se pudieron restablecer: " + string.Join(", ", notDone.Select(p => p.Key));
                CompleteOperation(activity, notDone.Count == 0, summary);
                SetStatus((notDone.Count == 0 ? "● " : "▲ ") + summary, notDone.Count == 0 ? "Reinicia para completar" : "Consulta Actividad");
                if (discarded > 0 || (remaining.Count > 0 && CurrentModuleKey() != "tweaks")) RenderCurrentTab();
                _reportFullReset(done, notDone);
            }
            finally { EndSystemChange(); }
        }

        private bool ConfirmFullReset(List<Dictionary<string, object>> detected, int journaled)
        {
            StackPanel body;
            WrapPanel actions;
            Window dialog = CreateAppDialog("Restablecer todo lo de Blackwall", 560, out body, out actions);
            body.Children.Add(DialogText("Se deshacen todos los ajustes de Blackwall que hay en este equipo, de cualquier versión:", TextPrimary, 12.5));
            if (journaled > 0) body.Children.Add(DialogText("• " + journaled + (journaled == 1 ? " cambio guardado vuelve" : " cambios guardados vuelven") + " a su valor anterior exacto.", TextSecondary, 12));
            if (detected.Count > 0)
            {
                body.Children.Add(DialogText("• Estos ajustes detectados vuelven a los valores de Windows:", TextSecondary, 12));
                var list = new StackPanel { Margin = new Thickness(14, 0, 0, 8) };
                foreach (var t in detected) list.Children.Add(new TextBlock { Text = GetStr(t, "shortTitle").Length > 0 ? GetStr(t, "shortTitle") : GetStr(t, "title"), Foreground = TextSecondary, FontSize = 12, TextWrapping = TextWrapping.Wrap });
                body.Children.Add(new ScrollViewer { Content = list, MaxHeight = Math.Max(160, SystemParameters.WorkArea.Height - 420), VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
            }
            body.Children.Add(DialogText("Para volver atrás después, usa el punto de restauración. Al terminar verás qué se restableció y qué no. Reinicia Windows: algunos servicios y ajustes de energía se completan al arrancar.", TextSecondary, 12));
            var repairPower = new CheckBox { Content = new TextBlock { Text = "Reparar también el plan de energía: se crea una copia del plan Equilibrado con el procesador al 100 % y se guarda copia de tus planes (no se borra ninguno)", TextWrapping = TextWrapping.Wrap }, Foreground = TextPrimary, FontSize = 12, Margin = new Thickness(0, 4, 0, 0) };
            body.Children.Add(repairPower);
            bool confirmed = false;
            AddDialogButton(actions, "Cancelar", false).Click += (s, e) => dialog.Close();
            AddDialogButton(actions, "Restablecer todo", true).Click += (s, e) => { confirmed = true; _repairPowerOnReset = repairPower.IsChecked == true; dialog.Close(); };
            ShowAppDialog(dialog);
            return confirmed;
        }

        // What «Restablecer todo» really left: re-read from the system afterwards, not assumed from the clicks.
        private void ReportFullReset(List<string> done, List<KeyValuePair<string, string>> notDone)
        {
            StackPanel body;
            WrapPanel actions;
            Window dialog = CreateAppDialog(notDone.Count == 0 ? "Todo restablecido" : "Restablecer todo: resultado", 560, out body, out actions);
            var list = new StackPanel();
            if (done.Count > 0)
            {
                list.Children.Add(DialogText("Restablecidos (" + done.Count + "), comprobado leyendo el sistema:", TextPrimary, 12.5));
                foreach (string t in done) list.Children.Add(DialogText("✓ " + t, TextSecondary, 12));
            }
            if (notDone.Count > 0)
            {
                list.Children.Add(DialogText("No se pudieron restablecer (" + notDone.Count + "):", TextPrimary, 12.5));
                foreach (var p in notDone) list.Children.Add(DialogText("✗ " + p.Key + " — " + p.Value, TextSecondary, 12));
            }
            body.Children.Add(new ScrollViewer { Content = list, MaxHeight = Math.Max(200, SystemParameters.WorkArea.Height - 380), VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
            body.Children.Add(DialogText("Reinicia Windows para completarlo. Cada operación y su comprobación están en " + ChangeLogPath + ".", TextSecondary, 12));
            // Notepad from System32, not whatever the profile associates with .log: this window runs as administrator.
            AddDialogButton(actions, "Abrir registro", false).Click += (s, e) => { try { Process.Start(new ProcessStartInfo(SystemToolPath("notepad.exe"), "\"" + ChangeLogPath + "\"") { UseShellExecute = false }); } catch (Exception ex) { AppendLog("No se pudo abrir el registro: " + ex.Message, "warn", "Seguridad"); } };
            AddDialogButton(actions, "Cerrar", true).Click += (s, e) => dialog.Close();
            ShowAppDialog(dialog);
        }

        private bool ConfirmLeftoverRevert(List<Dictionary<string, object>> leftovers)
        {
            StackPanel body;
            WrapPanel actions;
            Window dialog = CreateAppDialog("Revertir ajustes que no corresponden a este equipo", 540, out body, out actions);
            body.Children.Add(DialogText("Estos ajustes están aplicados pero no son para este equipo. Se volverá a los valores de Windows (o a los que había, si Blackwall los guardó), y antes se guardan los actuales para poder deshacerlo:", TextPrimary, 12.5));
            foreach (var t in leftovers)
                body.Children.Add(new TextBlock { Text = "• " + (GetStr(t, "shortTitle").Length > 0 ? GetStr(t, "shortTitle") : GetStr(t, "title")) + " — " + UnmetRequirement(t), Foreground = TextSecondary, FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 1, 0, 1) });
            body.Children.Add(DialogText("Algunos cambios terminan de deshacerse al reiniciar.", TextSecondary, 12));
            bool confirmed = false;
            AddDialogButton(actions, "Cancelar", false).Click += (s, e) => dialog.Close();
            AddDialogButton(actions, "Revertir", true).Click += (s, e) => { confirmed = true; dialog.Close(); };
            ShowAppDialog(dialog);
            return confirmed;
        }

        // "Portátil · AMD Radeon(TM) Graphics (integrada) · SSD · Windows 11": what the options below are tailored to.
        private string HardwareSummary()
        {
            var caps = _hardware == null ? null : GetDict(_hardware, "capabilities");
            if (caps == null || caps.Count == 0) return "Identificando el equipo…";
            var gpu = ConvertToDictList(_hardware.ContainsKey("gpus") ? _hardware["gpus"] : null).FirstOrDefault();
            var parts = new List<string> { GetBool(caps, "laptop") ? "Portátil" : "PC de escritorio" };
            if (gpu != null) parts.Add(GetStr(gpu, "name") + " (" + GetStr(gpu, "kindLabel").ToLowerInvariant() + ")");
            if (GetBool(caps, "systemSsd")) parts.Add("SSD"); else if (GetBool(caps, "systemHdd")) parts.Add("disco duro");
            parts.Add(GetBool(caps, "win11") ? "Windows 11" : GetBool(caps, "win10") ? "Windows 10" : "Windows");
            return string.Join(" · ", parts);
        }

        private const string DisplayClass =@"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";

        // Every display adapter, read the way Ceito does: from the driver's own registry entry (vendor by PCI ID,
        // real 64-bit memory size, driver version/date/provider). WMI lists only present adapters and adds the
        // live resolution; when WMI is slow or broken the driver class alone still answers. Dedicated GPUs come
        // first so a desktop's NVIDIA card is never hidden behind the CPU's integrated graphics. Unknown values
        // stay empty: nothing is invented.
        internal List<Dictionary<string, object>> ReadGpus()
        {
            var gpus = new List<Dictionary<string, object>>();
            foreach (var w in QueryAllWmi("root\\CIMV2", "SELECT Name, PNPDeviceID, AdapterRAM, DriverVersion, DriverDate, CurrentHorizontalResolution, CurrentVerticalResolution, CurrentRefreshRate FROM Win32_VideoController", false, 20))
            {
                string pnp = GetWmiStr(w, "PNPDeviceID", "");
                gpus.Add(BuildGpu(GetWmiStr(w, "Name", ""), pnp, DisplayDriverKeyFor(pnp), w));
            }
            if (gpus.Count == 0)
                using (var cls = Registry.LocalMachine.OpenSubKey(DisplayClass))
                    if (cls != null)
                        foreach (string sub in cls.GetSubKeyNames().Where(n => Regex.IsMatch(n, "^[0-9]{4}$")))
                        {
                            var reg = ReadDisplayDriverKey(DisplayClass + "\\" + sub);
                            if (reg != null && GetStr(reg, "MatchingDeviceId").StartsWith("PCI\\", StringComparison.OrdinalIgnoreCase))
                                gpus.Add(BuildGpu(GetStr(reg, "DriverDesc"), GetStr(reg, "MatchingDeviceId"), reg, null));
                        }
            return gpus.OrderBy(g => GetStr(g, "kind") == "dedicated" ? 0 : GetStr(g, "kind") == "integrated" ? 1 : 2).ToList();
        }

        private Dictionary<string, object> DisplayDriverKeyFor(string pnpDeviceId)
        {
            if (string.IsNullOrEmpty(pnpDeviceId)) return null;
            try
            {
                using (var device = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\" + pnpDeviceId))
                {
                    string driver = device == null ? null : device.GetValue("Driver") as string; // "{4d36e968-…}\0000"
                    return string.IsNullOrEmpty(driver) ? null : ReadDisplayDriverKey(@"SYSTEM\CurrentControlSet\Control\Class\" + driver);
                }
            }
            catch (System.Security.SecurityException) { return null; }
        }

        private static Dictionary<string, object> ReadDisplayDriverKey(string path)
        {
            using (var k = Registry.LocalMachine.OpenSubKey(path))
            {
                if (k == null) return null;
                var values = new Dictionary<string, object>();
                foreach (string name in new[] { "DriverDesc", "ProviderName", "DriverVersion", "DriverDate", "MatchingDeviceId", "HardwareInformation.qwMemorySize", "HardwareInformation.MemorySize" })
                {
                    object v = k.GetValue(name);
                    if (v != null) values[name] = v;
                }
                return values;
            }
        }

        // Integrated vs dedicated from the PCI vendor and the product name: NVIDIA ships no PC iGPU; Intel is
        // integrated except Arc A/B desktop cards; AMD is dedicated only for RX/Pro/FirePro boards ("Radeon(TM)
        // Graphics", "780M" and "RX Vega 11 Graphics" are APUs).
        internal static string ClassifyGpu(string vendorId, string name)
        {
            string n = (name ?? "").ToUpperInvariant();
            if (vendorId == "10DE") return "dedicated";
            if (vendorId == "8086") return Regex.IsMatch(n, @"ARC(\(TM\))?\s*[AB][0-9]{3}") ? "dedicated" : "integrated";
            if (vendorId == "1002" || vendorId == "1022")
            {
                bool apuName = n.Contains("GRAPHICS") && !Regex.IsMatch(n, @"\bRX\s*[0-9]{3,4}");
                return !apuName && Regex.IsMatch(n, @"\bRX\b|RADEON\s+PRO|FIREPRO|\bR[579]\s+[0-9]{3}|RADEON\s+VII|\bVEGA\s*(56|64)\b") ? "dedicated" : "integrated";
            }
            if (vendorId == "1414" || vendorId == "15AD" || vendorId == "80EE" || vendorId == "1AB8" || vendorId == "1234") return "virtual";
            return "unknown";
        }

        private Dictionary<string, object> BuildGpu(string name, string pnp, Dictionary<string, object> reg, Dictionary<string, object> wmi)
        {
            Match ven = Regex.Match(pnp ?? "", @"VEN_([0-9A-Fa-f]{4})");
            string vendorId = ven.Success ? ven.Groups[1].Value.ToUpperInvariant() : "";
            if (string.IsNullOrEmpty(name)) name = GetStr(reg, "DriverDesc");
            string vendor = vendorId == "10DE" ? "NVIDIA" : vendorId == "1002" || vendorId == "1022" ? "AMD" : vendorId == "8086" ? "Intel" : vendorId == "1414" ? "Microsoft" : GetStr(reg, "ProviderName");
            string kind = pnp != null && !pnp.StartsWith("PCI\\", StringComparison.OrdinalIgnoreCase) && pnp.Length > 0 ? "virtual" : ClassifyGpu(vendorId, name);
            // The 32-bit AdapterRAM wraps above 4 GB; the driver's QWORD is the real figure.
            long memory = RegistryBytes(reg, "HardwareInformation.qwMemorySize");
            if (memory <= 0) memory = RegistryBytes(reg, "HardwareInformation.MemorySize");
            if (memory <= 0 && wmi != null) { long adapterRam = GetWmiLong(wmi, "AdapterRAM", 0); if (adapterRam > 0 && adapterRam < uint.MaxValue) memory = adapterRam; }
            string version = GetStr(reg, "DriverVersion"); if (version.Length == 0 && wmi != null) version = GetWmiStr(wmi, "DriverVersion", "");
            string date = ParseDriverDate(GetStr(reg, "DriverDate")); if (date.Length == 0 && wmi != null) { date = FormatWmiDate(GetWmiStr(wmi, "DriverDate", "")); if (date == "N/A") date = ""; }
            int width = wmi == null ? 0 : GetWmiInt(wmi, "CurrentHorizontalResolution", 0), height = wmi == null ? 0 : GetWmiInt(wmi, "CurrentVerticalResolution", 0), hz = wmi == null ? 0 : GetWmiInt(wmi, "CurrentRefreshRate", 0);
            var gpu = new Dictionary<string, object>
            {
                { "name", name.Length > 0 ? name : "GPU sin nombre" },
                { "vendor", vendor },
                { "vendorId", vendorId },
                { "kind", kind },
                { "kindLabel", kind == "dedicated" ? "Dedicada" : kind == "integrated" ? "Integrada" : kind == "virtual" ? "Virtual / remota" : "Sin clasificar" },
                { "vramGb", memory > 0 ? (object)Math.Round(memory / 1073741824.0, 2) : "No detectado" },
                { "driverVersion", version.Length > 0 ? version : "No detectado" },
                { "driverDate", date.Length > 0 ? date : "No detectado" },
                { "driverProvider", GetStr(reg, "ProviderName").Length > 0 ? GetStr(reg, "ProviderName") : "No detectado" },
                { "resolution", width > 0 && height > 0 ? width + "x" + height : "Sin pantalla activa" },
                { "refreshRateHz", hz > 1 ? (object)hz : "—" }
            };
            // NVIDIA's own version number (e.g. 31.0.15.6094 → 560.94) is what its driver pages use.
            string digits = version.Replace(".", "");
            if (vendor == "NVIDIA" && digits.Length >= 5) gpu["nvidiaDriver"] = digits.Substring(digits.Length - 5, 3) + "." + digits.Substring(digits.Length - 2);
            return gpu;
        }

        private static long RegistryBytes(Dictionary<string, object> reg, string name)
        {
            object v;
            if (reg == null || !reg.TryGetValue(name, out v)) return 0;
            if (v is long) return (long)v;
            if (v is int) return unchecked((uint)(int)v);
            var bytes = v as byte[];
            if (bytes != null && bytes.Length >= 8) return BitConverter.ToInt64(bytes, 0);
            if (bytes != null && bytes.Length >= 4) return BitConverter.ToUInt32(bytes, 0);
            return 0;
        }

        // Display drivers store DriverDate as "M-d-yyyy".
        private static string ParseDriverDate(string raw)
        {
            DateTime date;
            return DateTime.TryParseExact(raw ?? "", new[] { "M-d-yyyy", "MM-dd-yyyy" }, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out date) ? date.ToString("yyyy-MM-dd") : "";
        }

        private string FormatWmiDate(string dmtf)
        {
            if (!string.IsNullOrEmpty(dmtf) && dmtf.Length >= 8)
                return dmtf.Substring(0, 4) + "-" + dmtf.Substring(4, 2) + "-" + dmtf.Substring(6, 2);
            return "N/A";
        }

        private void CollectUninstallEntries(RegistryKey root, string path, List<KeyValuePair<string, string>> target)
        {
            try
            {
                using (var baseKey = root.OpenSubKey(path))
                {
                    if (baseKey == null) return;
                    foreach (string subName in baseKey.GetSubKeyNames())
                    {
                        try
                        {
                            using (var sk = baseKey.OpenSubKey(subName))
                            {
                                if (sk == null) continue;
                                string dn = Convert.ToString(sk.GetValue("DisplayName") ?? "");
                                if (!string.IsNullOrEmpty(dn))
                                {
                                    string dv = Convert.ToString(sk.GetValue("DisplayVersion") ?? "Instalado");
                                    target.Add(new KeyValuePair<string, string>(dn, dv));
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        // ====================================================================
        // GESTIÓN DE TEMA CYBERPUNK MURO NEGRO / ARASAKA CLARO EN TIEMPO REAL
        // ====================================================================
        private Color ColorHex(string hex)
        {
            return (Color)ColorConverter.ConvertFromString(hex);
        }

        private SolidColorBrush BrushHex(string hex)
        {
            return new SolidColorBrush(ColorHex(hex));
        }

        private void UpdateThemeBrushes()
        {
            _cachedPages.Clear();
            if (_network != null) _network.Dark = _isDark;
            if (BgApp == null)
            {
                // Primera inicialización de pinceles
                BgApp = BrushHex(_isDark ? "#090B10" : "#D1D6DE");
                BgSidebar = BrushHex(_isDark ? "#0D1016" : "#DADEE4");
                BgSurface = BrushHex(_isDark ? "#141820" : "#DFE3E8");
                BgElevated = BrushHex(_isDark ? "#1C222D" : "#C2CAD4");
                BorderSubtle = BrushHex(_isDark ? "#424C5D" : "#748294");
                TextPrimary = BrushHex(_isDark ? "#EEF2F7" : "#24303E");
                TextSecondary = BrushHex(_isDark ? "#A7B0BF" : "#465464");
                AccentBrush = BrushHex(_isDark ? "#8F1828" : "#8F1828");
                CyberCyanBrush = BrushHex(_isDark ? "#FF8B80" : "#873A36");
                RiskLowBg = BrushHex(_isDark ? "#0B1E19" : "#CCDCD2");
                RiskLowText = BrushHex(_isDark ? "#8BD8B5" : "#235C3C");
                RiskMedBg = BrushHex(_isDark ? "#2A2207" : "#DCD2BC");
                RiskMedText = BrushHex(_isDark ? "#E8C080" : "#6B4C15");
                RiskHighBg = BrushHex(_isDark ? "#2B0A11" : "#E5CDD1");
                RiskHighText = BrushHex(_isDark ? "#FF8998" : "#9F283D");
            }
            else
            {
                // Mutación reactiva en caliente sin destruir el árbol visual
                BgApp.Color = ColorHex(_isDark ? "#090B10" : "#D1D6DE");
                BgSidebar.Color = ColorHex(_isDark ? "#0D1016" : "#DADEE4");
                BgSurface.Color = ColorHex(_isDark ? "#141820" : "#DFE3E8");
                BgElevated.Color = ColorHex(_isDark ? "#1C222D" : "#C2CAD4");
                BorderSubtle.Color = ColorHex(_isDark ? "#424C5D" : "#748294");
                TextPrimary.Color = ColorHex(_isDark ? "#EEF2F7" : "#24303E");
                TextSecondary.Color = ColorHex(_isDark ? "#A7B0BF" : "#465464");
                AccentBrush.Color = ColorHex(_isDark ? "#8F1828" : "#8F1828");
                CyberCyanBrush.Color = ColorHex(_isDark ? "#FF8B80" : "#873A36");
                RiskLowBg.Color = ColorHex(_isDark ? "#0B1E19" : "#CCDCD2");
                RiskLowText.Color = ColorHex(_isDark ? "#8BD8B5" : "#235C3C");
                RiskMedBg.Color = ColorHex(_isDark ? "#2A2207" : "#DCD2BC");
                RiskMedText.Color = ColorHex(_isDark ? "#E8C080" : "#6B4C15");
                RiskHighBg.Color = ColorHex(_isDark ? "#2B0A11" : "#E5CDD1");
                RiskHighText.Color = ColorHex(_isDark ? "#FF8998" : "#9F283D");
            }
            // WPF may freeze template resources; keep the mutable palette outside that dictionary.
            Resources["CyberFocusBrush"] = CyberCyanBrush.Clone();
            Resources["CyberTrackBrush"] = BorderSubtle.Clone();
            Resources["ToolTipText"] = TextPrimary.Clone();
            Resources[SystemColors.HighlightBrushKey] = CyberCyanBrush.Clone();
            Resources[SystemColors.HighlightTextBrushKey] = BgSidebar.Clone();
            Resources["MaterialSurface"] = MaterialGradient(_isDark ? "#E61B1D27" : "#ECE3E6EB", _isDark ? "#DC10121A" : "#E6D4DAE2");
            Resources["MaterialButtonSurface"] = MaterialGradient(_isDark ? "#303947" : "#D9DEE6", _isDark ? "#141920" : "#BCC6D3");
            Resources["DashboardButtonSurface"] = MaterialGradient(_isDark ? "#252A32" : "#D9DEE6", _isDark ? "#090B0E" : "#BCC6D3");
            Resources["MaterialSilver"] = MaterialGradient(_isDark ? "#F4F7FC" : "#CBD3DE", _isDark ? "#AAB6C7" : "#AAB7C8");
            Resources["SwitchOnTrack"] = _isDark ? SwitchOnTrackDark : SwitchOnTrackLight;
            Resources["SwitchOnEdge"] = _isDark ? RiskLowText.Clone() : SwitchOnTrackLight;
            var edge = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(1, 1) };
            edge.GradientStops.Add(new GradientStop(ColorHex(_isDark ? "#B3BECE" : "#B8C2CE"), 0));
            edge.GradientStops.Add(new GradientStop(ColorHex(_isDark ? "#424C5D" : "#8A96A5"), 0.19));
            edge.GradientStops.Add(new GradientStop(ColorHex(_isDark ? "#252D39" : "#C5CCD5"), 0.55));
            edge.GradientStops.Add(new GradientStop(ColorHex(_isDark ? "#8E9AAC" : "#8E9AAC"), 0.88));
            edge.GradientStops.Add(new GradientStop(ColorHex(_isDark ? "#303A49" : "#BCC7D6"), 1));
            edge.Freeze();
            Resources["MaterialEdge"] = edge;
            var dashboardEdge = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(1, 1) };
            SetDashboardEdgeMotion(false);
            _dashboardEdgeRotation = new RotateTransform(0, 0.5, 0.5);
            dashboardEdge.RelativeTransform = _dashboardEdgeRotation;
            dashboardEdge.GradientStops.Add(new GradientStop(ColorHex(_isDark ? "#F2F4F8" : "#788594"), 0));
            dashboardEdge.GradientStops.Add(new GradientStop(ColorHex(_isDark ? "#C9CED7" : "#96A2AF"), 0.08));
            dashboardEdge.GradientStops.Add(new GradientStop(ColorHex(_isDark ? "#7D8797" : "#ADB7C2"), 0.22));
            dashboardEdge.GradientStops.Add(new GradientStop(ColorHex(_isDark ? "#353B49" : "#CFD5DC"), 0.56));
            dashboardEdge.GradientStops.Add(new GradientStop(ColorHex(_isDark ? "#A2AAB8" : "#A3AFBC"), 0.73));
            dashboardEdge.GradientStops.Add(new GradientStop(ColorHex(_isDark ? "#E4E8EF" : "#8996A5"), 0.84));
            dashboardEdge.GradientStops.Add(new GradientStop(ColorHex(_isDark ? "#858FA2" : "#BCC5CF"), 1));
            Resources["DashboardButtonEdge"] = dashboardEdge;
            UpdateAmbientMotion();
        }

        private LinearGradientBrush MaterialGradient(string top, string bottom)
        {
            var brush = new LinearGradientBrush(ColorHex(top), ColorHex(bottom), new Point(0, 0), new Point(0, 1));
            brush.Freeze();
            return brush;
        }

        private void TriggerLogoGlitch()
        {
            if (_logoBox == null || !MotionAllowed) return;
            try
            {
                DoubleAnimation anim = new DoubleAnimation
                {
                    From = 0.72,
                    To = 1.0,
                    Duration = TimeSpan.FromMilliseconds(180),
                    FillBehavior = FillBehavior.Stop
                };
                _logoBox.BeginAnimation(UIElement.OpacityProperty, anim);
            }
            catch { }
        }

        private const string GlyphMinimize = "", GlyphMaximize = "", GlyphRestore = "", GlyphClose = "";
        private static readonly ControlTemplate WindowControlTemplate = (ControlTemplate)System.Windows.Markup.XamlReader.Parse(@"
            <ControlTemplate xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' TargetType='Button'>
                <Border Background='{TemplateBinding Background}' CornerRadius='8'>
                    <ContentPresenter HorizontalAlignment='Center' VerticalAlignment='Center'/>
                </Border>
            </ControlTemplate>");

        private Button CreateWindowControlButton(string glyph, string name, Action onClick, bool isClose = false)
        {
            TextBlock txt = new TextBlock
            {
                Text = glyph,
                FontFamily = NavIconFont,
                FontSize = 10.5,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Foreground = TextPrimary
            };

            Button btn = new Button
            {
                Width = 42,
                Height = 32,
                MinHeight = 0,
                Margin = new Thickness(1, 0, 1, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Content = txt,
                Template = WindowControlTemplate,
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                Cursor = Cursors.Hand,
                ToolTip = name
            };
            System.Windows.Automation.AutomationProperties.SetName(btn, name);

            WindowChrome.SetIsHitTestVisibleInChrome(btn, true);

            Action highlight = () =>
            {
                btn.Background = isClose ? BrushHex("#C42B1C") : BgElevated;
                txt.Foreground = isClose ? Brushes.White : TextPrimary;
            };
            Action reset = () =>
            {
                if (btn.IsMouseOver || btn.IsKeyboardFocused) return;
                btn.Background = Brushes.Transparent;
                txt.Foreground = TextPrimary;
            };
            btn.MouseEnter += (s, e) => highlight();
            btn.GotKeyboardFocus += (s, e) => highlight();
            btn.MouseLeave += (s, e) => reset();
            btn.LostKeyboardFocus += (s, e) => reset();

            btn.Click += (s, e) => onClick();
            return btn;
        }

        private void UpdateMaximizeButton()
        {
            if (_maxBtn == null) return;
            bool maximized = WindowState == WindowState.Maximized;
            ((TextBlock)_maxBtn.Content).Text = maximized ? GlyphRestore : GlyphMaximize;
            string name = maximized ? "Restaurar" : "Maximizar";
            _maxBtn.ToolTip = name;
            System.Windows.Automation.AutomationProperties.SetName(_maxBtn, name);
        }

        // ====================================================================
        // CONSTRUCCIÓN DE LA INTERFAZ NATIVA WPF
        // ====================================================================
        private void BuildShellUI()
        {
            Background = BgApp;
            FontFamily = new FontFamily("Segoe UI Variable Display, Segoe UI");
            FontSize = 13;
            UseLayoutRounding = true;
            SnapsToDevicePixels = true;
            TextOptions.SetTextFormattingMode(this, TextFormattingMode.Display);
            Resources[typeof(Button)] = (Style)System.Windows.Markup.XamlReader.Parse(@"
                <Style xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
                       xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml' TargetType='Button'>
                    <Setter Property='MinHeight' Value='38'/>
                    <Setter Property='BorderBrush' Value='{DynamicResource MaterialEdge}'/>
                    <Setter Property='BorderThickness' Value='1'/>
                    <Setter Property='FocusVisualStyle' Value='{x:Null}'/>
                    <Setter Property='Template'>
                        <Setter.Value><ControlTemplate TargetType='Button'>
                            <Grid>
                            <Border x:Name='Frame'
                                BorderBrush='{TemplateBinding BorderBrush}' BorderThickness='{TemplateBinding BorderThickness}'
                                CornerRadius='20' SnapsToDevicePixels='True'>
                                <Grid>
                                    <Border Background='{TemplateBinding Background}' BorderBrush='#26FFFFFF' BorderThickness='0,1,0,0' CornerRadius='19' Padding='{TemplateBinding Padding}'>
                                        <ContentPresenter HorizontalAlignment='{TemplateBinding HorizontalContentAlignment}'
                                            VerticalAlignment='Center' RecognizesAccessKey='True'/>
                                    </Border>
                                    <Border x:Name='Hover' Background='#0EFFFFFF' Opacity='0' CornerRadius='19' IsHitTestVisible='False'/>
                                    <Border x:Name='Sheen' BorderThickness='1.4' Margin='-1' CornerRadius='20' IsHitTestVisible='False'/>
                                </Grid>
                            </Border>
                            <!-- Windows-style keyboard focus: 2px ring outside the pill, never a rectangle over the rounded shape. -->
                            <Border x:Name='FocusRing' BorderBrush='{DynamicResource CyberFocusBrush}' BorderThickness='2' Margin='-3'
                                CornerRadius='23' IsHitTestVisible='False' Visibility='Hidden'/>
                            </Grid>
                            <ControlTemplate.Triggers>
                                <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='Hover' Property='Opacity' Value='1'/></Trigger>
                                <Trigger Property='IsPressed' Value='True'><Setter TargetName='Frame' Property='Opacity' Value='0.72'/></Trigger>
                                <Trigger Property='IsKeyboardFocused' Value='True'>
                                    <Setter TargetName='Frame' Property='BorderBrush' Value='{DynamicResource CyberFocusBrush}'/>
                                    <Setter TargetName='FocusRing' Property='Visibility' Value='Visible'/>
                                </Trigger>
                                <Trigger Property='IsEnabled' Value='False'><Setter Property='Opacity' Value='0.4'/></Trigger>
                            </ControlTemplate.Triggers>
                        </ControlTemplate></Setter.Value>
                    </Setter>
                </Style>");
            ((Style)Resources[typeof(Button)]).Setters.Add(new EventSetter(FrameworkElement.LoadedEvent, new RoutedEventHandler(OnMotionButtonLoaded)));
            // Navigation rail item (Windows 11 style): rounded hover, short accent indicator on the left, 2px focus ring.
            Resources["NavButton"] = (Style)System.Windows.Markup.XamlReader.Parse(@"
                <Style xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
                       xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml' TargetType='Button'>
                    <Setter Property='FocusVisualStyle' Value='{x:Null}'/>
                    <Setter Property='Background' Value='Transparent'/>
                    <Setter Property='BorderBrush' Value='Transparent'/>
                    <Setter Property='Template'>
                        <Setter.Value><ControlTemplate TargetType='Button'>
                            <Grid>
                                <Border x:Name='Bg' Background='{TemplateBinding Background}' CornerRadius='10'/>
                                <Border x:Name='Hover' Background='{DynamicResource MaterialButtonSurface}' CornerRadius='10' Opacity='0' IsHitTestVisible='False'/>
                                <Border Width='3' Height='18' CornerRadius='1.5' HorizontalAlignment='Left' VerticalAlignment='Center' Background='{TemplateBinding BorderBrush}' IsHitTestVisible='False'/>
                                <ContentPresenter Margin='{TemplateBinding Padding}' HorizontalAlignment='{TemplateBinding HorizontalContentAlignment}' VerticalAlignment='Center' RecognizesAccessKey='True'/>
                                <Border x:Name='FocusRing' BorderBrush='{DynamicResource CyberFocusBrush}' BorderThickness='2' Margin='-2' CornerRadius='12' IsHitTestVisible='False' Visibility='Hidden'/>
                            </Grid>
                            <ControlTemplate.Triggers>
                                <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='Hover' Property='Opacity' Value='0.55'/></Trigger>
                                <Trigger Property='IsPressed' Value='True'><Setter TargetName='Hover' Property='Opacity' Value='0.85'/></Trigger>
                                <Trigger Property='IsKeyboardFocused' Value='True'><Setter TargetName='FocusRing' Property='Visibility' Value='Visible'/></Trigger>
                            </ControlTemplate.Triggers>
                        </ControlTemplate></Setter.Value>
                    </Setter>
                </Style>");
            // Text-only actions (Detalles, Cambiar, Mostrar): no pill frame, same 2px keyboard focus ring.
            Resources["FlatButton"] = (Style)System.Windows.Markup.XamlReader.Parse(@"
                <Style xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
                       xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml' TargetType='Button'>
                    <Setter Property='FocusVisualStyle' Value='{x:Null}'/>
                    <Setter Property='Background' Value='Transparent'/>
                    <Setter Property='Template'>
                        <Setter.Value><ControlTemplate TargetType='Button'>
                            <Grid>
                                <Border x:Name='Bg' Background='{TemplateBinding Background}' Padding='{TemplateBinding Padding}' CornerRadius='6'>
                                    <ContentPresenter HorizontalAlignment='{TemplateBinding HorizontalContentAlignment}' VerticalAlignment='Center' RecognizesAccessKey='True'/>
                                </Border>
                                <Border x:Name='FocusRing' BorderBrush='{DynamicResource CyberFocusBrush}' BorderThickness='2' Margin='-3' CornerRadius='8' IsHitTestVisible='False' Visibility='Hidden'/>
                            </Grid>
                            <ControlTemplate.Triggers>
                                <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='Bg' Property='Opacity' Value='0.75'/></Trigger>
                                <Trigger Property='IsKeyboardFocused' Value='True'><Setter TargetName='FocusRing' Property='Visibility' Value='Visible'/></Trigger>
                                <Trigger Property='IsEnabled' Value='False'><Setter Property='Opacity' Value='0.4'/></Trigger>
                            </ControlTemplate.Triggers>
                        </ControlTemplate></Setter.Value>
                    </Setter>
                </Style>");
            // Rounded metallic Blackwall CheckBox (replaces classic white Windows square across Software & WinUtil).
            Resources[typeof(CheckBox)] = (Style)System.Windows.Markup.XamlReader.Parse(@"
                <Style xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
                       xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml' TargetType='CheckBox'>
                    <Setter Property='FocusVisualStyle' Value='{x:Null}'/>
                    <Setter Property='VerticalContentAlignment' Value='Center'/>
                    <Setter Property='Cursor' Value='Hand'/>
                    <Setter Property='Template'>
                        <Setter.Value><ControlTemplate TargetType='CheckBox'>
                            <Grid Background='Transparent'>
                                <Grid.ColumnDefinitions>
                                    <ColumnDefinition Width='Auto'/>
                                    <ColumnDefinition Width='*'/>
                                </Grid.ColumnDefinitions>
                                <Grid Width='20' Height='20' VerticalAlignment='Center'>
                                    <Border x:Name='Box' CornerRadius='6'
                                            Background='{DynamicResource MaterialButtonSurface}'
                                            BorderBrush='{DynamicResource MaterialEdge}'
                                            BorderThickness='1' SnapsToDevicePixels='True'>
                                        <Grid>
                                            <Border x:Name='Hover' Background='#18FFFFFF' Opacity='0' CornerRadius='5' IsHitTestVisible='False'/>
                                            <Path x:Name='CheckMark' Data='M 4.5,10 L 8.2,13.6 L 15.2,6.2'
                                                  Stroke='#FFFFFF' StrokeThickness='2.1' StrokeStartLineCap='Round'
                                                  StrokeEndLineCap='Round' StrokeLineJoin='Round'
                                                  Visibility='Collapsed' IsHitTestVisible='False'/>
                                        </Grid>
                                    </Border>
                                    <Border x:Name='FocusRing' BorderBrush='{DynamicResource CyberFocusBrush}' BorderThickness='2'
                                            Margin='-3' CornerRadius='8' IsHitTestVisible='False' Visibility='Hidden'/>
                                </Grid>
                                <ContentPresenter x:Name='ContentSite' Grid.Column='1' Margin='8,0,0,0'
                                                  VerticalAlignment='{TemplateBinding VerticalContentAlignment}'
                                                  HorizontalAlignment='{TemplateBinding HorizontalContentAlignment}'
                                                  RecognizesAccessKey='True'/>
                            </Grid>
                            <ControlTemplate.Triggers>
                                <Trigger Property='Content' Value='{x:Null}'>
                                    <Setter TargetName='ContentSite' Property='Visibility' Value='Collapsed'/>
                                </Trigger>
                                <Trigger Property='IsMouseOver' Value='True'>
                                    <Setter TargetName='Hover' Property='Opacity' Value='1'/>
                                </Trigger>
                                <Trigger Property='IsChecked' Value='True'>
                                    <Setter TargetName='Box' Property='Background' Value='#8F1828'/>
                                    <Setter TargetName='Box' Property='BorderBrush' Value='#FF8B80'/>
                                    <Setter TargetName='CheckMark' Property='Visibility' Value='Visible'/>
                                </Trigger>
                                <Trigger Property='IsKeyboardFocused' Value='True'>
                                    <Setter TargetName='FocusRing' Property='Visibility' Value='Visible'/>
                                </Trigger>
                                <Trigger Property='IsEnabled' Value='False'>
                                    <Setter Property='Opacity' Value='0.4'/>
                                </Trigger>
                            </ControlTemplate.Triggers>
                        </ControlTemplate></Setter.Value>
                    </Setter>
                </Style>");
            // Native Blackwall metallic ToolTip for 1.2s hover descriptions in WinUtil and Software.
            Resources[typeof(ToolTip)] = (Style)System.Windows.Markup.XamlReader.Parse(@"
                <Style xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
                       xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml' TargetType='ToolTip'>
                    <Setter Property='Foreground' Value='{DynamicResource ToolTipText}'/>
                    <Setter Property='FontSize' Value='12'/>
                    <Setter Property='MaxWidth' Value='360'/>
                    <Setter Property='HasDropShadow' Value='False'/>
                    <Setter Property='Template'>
                        <Setter.Value><ControlTemplate TargetType='ToolTip'>
                            <Border CornerRadius='10' Padding='12,9'
                                    Background='{DynamicResource MaterialSurface}'
                                    BorderBrush='{DynamicResource MaterialEdge}'
                                    BorderThickness='1'>
                                <ContentPresenter/>
                            </Border>
                        </ControlTemplate></Setter.Value>
                    </Setter>
                </Style>");
            Resources[typeof(ScrollBar)] = (Style)System.Windows.Markup.XamlReader.Parse(@"
                <Style xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
                       xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml' TargetType='ScrollBar'>
                    <Setter Property='Width' Value='14'/>
                    <Setter Property='Background' Value='Transparent'/>
                    <Setter Property='Template'><Setter.Value><ControlTemplate TargetType='ScrollBar'>
                        <Grid><Border Background='{DynamicResource CyberTrackBrush}' Opacity='0.22' CornerRadius='7' Margin='4,1' IsHitTestVisible='False'/>
                        <Track x:Name='PART_Track' Orientation='{TemplateBinding Orientation}' IsDirectionReversed='True'
                            Minimum='{TemplateBinding Minimum}' Maximum='{TemplateBinding Maximum}'
                            ViewportSize='{TemplateBinding ViewportSize}' Value='{Binding Value, RelativeSource={RelativeSource TemplatedParent}, Mode=TwoWay}'>
                            <Track.DecreaseRepeatButton><RepeatButton x:Name='PageBefore' Command='ScrollBar.PageUpCommand' Background='Transparent' Focusable='False'>
                                <RepeatButton.Template><ControlTemplate TargetType='RepeatButton'><Border Background='Transparent'/></ControlTemplate></RepeatButton.Template>
                            </RepeatButton></Track.DecreaseRepeatButton>
                            <Track.Thumb><Thumb Background='{DynamicResource CyberTrackBrush}'>
                                <Thumb.Template><ControlTemplate TargetType='Thumb'><Border x:Name='Grip' Background='{TemplateBinding Background}' BorderBrush='{DynamicResource CyberFocusBrush}' BorderThickness='0,0,1,0' CornerRadius='5' Margin='3,2'/>
                                    <ControlTemplate.Triggers><Trigger Property='IsMouseOver' Value='True'><Setter TargetName='Grip' Property='Background' Value='{DynamicResource CyberFocusBrush}'/></Trigger></ControlTemplate.Triggers>
                                </ControlTemplate></Thumb.Template>
                            </Thumb></Track.Thumb>
                            <Track.IncreaseRepeatButton><RepeatButton x:Name='PageAfter' Command='ScrollBar.PageDownCommand' Background='Transparent' Focusable='False'>
                                <RepeatButton.Template><ControlTemplate TargetType='RepeatButton'><Border Background='Transparent'/></ControlTemplate></RepeatButton.Template>
                            </RepeatButton></Track.IncreaseRepeatButton>
                        </Track></Grid>
                        <ControlTemplate.Triggers><Trigger Property='Orientation' Value='Horizontal'>
                            <Setter TargetName='PART_Track' Property='IsDirectionReversed' Value='False'/>
                            <Setter TargetName='PageBefore' Property='Command' Value='ScrollBar.PageLeftCommand'/>
                            <Setter TargetName='PageAfter' Property='Command' Value='ScrollBar.PageRightCommand'/>
                        </Trigger></ControlTemplate.Triggers>
                    </ControlTemplate></Setter.Value></Setter>
                    <Style.Triggers><Trigger Property='Orientation' Value='Horizontal'>
                        <Setter Property='Width' Value='Auto'/><Setter Property='Height' Value='14'/>
                    </Trigger></Style.Triggers>
                </Style>");
            _rootGrid = new Grid();
            _rootGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(54) });
            _rootGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            _rootGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(40) });

            // 1. BARRA SUPERIOR INTEGRADA (CUSTOM TITLEBAR CYBERPUNK CON WINDOW CHROME)
            Border topBar = new Border
            {
                Background = BgSidebar,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(14, 0, 0, 0)
            };

            Grid topGrid = new Grid();
            topGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            topGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            topGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            // Col 0: Logo Cyberpunk Blackwall ICE + Marca
            StackPanel brandStack = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, MinWidth = 210, MaxWidth = 310 };
            WindowChrome.SetIsHitTestVisibleInChrome(brandStack, true);

            _logoBox = new Border
            {
                Width = 34,
                Height = 34,
                CornerRadius = new CornerRadius(0, 0, 9, 0),
                Background = Brushes.Transparent,
                Margin = new Thickness(0, 0, 10, 0),
                Cursor = Cursors.Hand
            };
            using (Stream logoStream = Assembly.GetExecutingAssembly().GetManifestResourceStream("blackwall-mark.png"))
            {
                if (logoStream != null)
                {
                    var logo = new BitmapImage();
                    logo.BeginInit();
                    logo.CacheOption = BitmapCacheOption.OnLoad;
                    logo.StreamSource = logoStream;
                    logo.EndInit();
                    logo.Freeze();
                    Icon = logo;
                    _logoBox.Child = new Image { Source = logo, Stretch = Stretch.Uniform };
                }
            }
            _logoBox.MouseLeftButtonUp += (s, e) => TriggerLogoGlitch();
            _logoBox.Effect = new System.Windows.Media.Effects.DropShadowEffect { Color = ColorHex("#EF4055"), BlurRadius = 3, ShadowDepth = 0, Opacity = 0.8 };
            brandStack.Children.Add(_logoBox);

            StackPanel titleStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            StackPanel brandLine = new StackPanel { Orientation = Orientation.Horizontal };
            brandLine.Children.Add(new TextBlock
            {
                Text = "BLACKWALL",
                Foreground = TextPrimary,
                FontWeight = FontWeights.Black,
                FontSize = 14.5
            });
            brandLine.Children.Add(new TextBlock
            {
                Text = " / MN",
                Foreground = CyberCyanBrush,
                FontWeight = FontWeights.Bold,
                FontSize = 11.5,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(5, 0, 0, 0)
            });
            titleStack.Children.Add(brandLine);

            string initialBadge = _hardware != null && _hardware.ContainsKey("chassis")
                ? FormatChassisHeader(_hardware["chassis"] as Dictionary<string, object>)
                : "Windows";
            _deviceBadgeText = new TextBlock
            {
                Text = initialBadge,
                ToolTip = initialBadge,
                Foreground = CyberCyanBrush,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                MaxWidth = 250,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            titleStack.Children.Add(_deviceBadgeText);
            brandStack.Children.Add(titleStack);
            Grid.SetColumn(brandStack, 0);
            topGrid.Children.Add(brandStack);

            // Col 1: Buscador Global Central (Omnibox Ctrl+K)
            Grid omniboxContainer = new Grid
            {
                MaxWidth = 520,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                Margin = new Thickness(12, 0, 12, 0)
            };
            WindowChrome.SetIsHitTestVisibleInChrome(omniboxContainer, true);

            Border omniBorder = new Border
            {
                Background = BgSurface,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(18),
                Height = 35,
                Padding = new Thickness(10, 0, 10, 0)
            };
            WindowChrome.SetIsHitTestVisibleInChrome(omniBorder, true);

            DockPanel omniDock = new DockPanel { LastChildFill = true };
            TextBlock searchIcon = new TextBlock
            {
                Text = "⌕",
                Foreground = TextSecondary,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 6, 0)
            };
            DockPanel.SetDock(searchIcon, Dock.Left);
            omniDock.Children.Add(searchIcon);

            Border kbdBadge = new Border
            {
                Background = BgElevated,
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 2, 6, 2),
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(6, 0, 0, 0)
            };
            kbdBadge.Child = new TextBlock { Text = "Ctrl+K", Foreground = TextSecondary, FontSize = 10, FontWeight = FontWeights.Bold };
            DockPanel.SetDock(kbdBadge, Dock.Right);
            omniDock.Children.Add(kbdBadge);

            _omniboxInput = new TextBox
            {
                Background = Brushes.Transparent,
                Foreground = TextPrimary,
                CaretBrush = TextPrimary,
                BorderThickness = new Thickness(0),
                VerticalContentAlignment = VerticalAlignment.Center,
                FontSize = 12.5
            };
            WindowChrome.SetIsHitTestVisibleInChrome(_omniboxInput, true);
            _omniboxInput.TextChanged += OnOmniboxTextChanged;
            _omniboxInput.PreviewKeyDown += OnOmniboxKeyDown;
            _omniboxInput.ToolTip = "Buscar hardware, ajustes y software · Ctrl+K";
            System.Windows.Automation.AutomationProperties.SetName(_omniboxInput, "Buscar en Blackwall");
            omniDock.Children.Add(_omniboxInput);
            omniBorder.Child = omniDock;
            omniboxContainer.Children.Add(omniBorder);
            var searchHint = new TextBlock { Text = "Buscar en Blackwall", Foreground = TextSecondary, FontSize = 12, Margin = new Thickness(34, 0, 76, 0), VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis, IsHitTestVisible = false };
            omniboxContainer.Children.Add(searchHint);
            _omniboxInput.TextChanged += (s, e) => searchHint.Visibility = string.IsNullOrEmpty(_omniboxInput.Text) ? Visibility.Visible : Visibility.Collapsed;
            var searchSheen = new Border { BorderBrush = Brushes.Transparent, BorderThickness = new Thickness(1.5), CornerRadius = new CornerRadius(18), Height = 35, IsHitTestVisible = false };
            omniboxContainer.Children.Add(searchSheen);
            omniBorder.MouseEnter += (s, e) => PlaySearchSheen(searchSheen);
            _omniboxInput.GotKeyboardFocus += (s, e) => PlaySearchSheen(searchSheen);

            _omniboxPopup = new Popup
            {
                PlacementTarget = omniBorder,
                Placement = PlacementMode.Bottom,
                StaysOpen = false,
                AllowsTransparency = true,
                Width = 520
            };
            _omniboxPopup.Resources.MergedDictionaries.Add(Resources);
            omniBorder.SizeChanged += (s, e) => _omniboxPopup.Width = Math.Max(300, omniBorder.ActualWidth);
            Border popupBorder = new Border
            {
                Background = BgSurface,
                BorderBrush = AccentBrush,
                BorderThickness = new Thickness(1.5),
                CornerRadius = new CornerRadius(14),
                Padding = new Thickness(8),
                Margin = new Thickness(0, 4, 0, 0)
            };
            _omniboxResultsPanel = new StackPanel();
            var searchScroll = CreateSmoothScroller();
            searchScroll.MaxHeight = 390;
            searchScroll.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            searchScroll.Content = _omniboxResultsPanel;
            popupBorder.Child = searchScroll;
            _omniboxPopup.Child = popupBorder;

            Grid.SetColumn(omniboxContainer, 1);
            topGrid.Children.Add(omniboxContainer);

            // Col 2: Botones de Acción + Separador + Controles de Ventana (Min, Max/Restore, Close)
            StackPanel rightContainer = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Stretch };

            StackPanel actionsStack = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            WindowChrome.SetIsHitTestVisibleInChrome(actionsStack, true);

            Button rpBtn = CreateStyledButton("Restauración", false);
            rpBtn.ToolTip = "Crear un punto de restauración de Windows";
            rpBtn.Margin = new Thickness(0, 0, 6, 0);
            rpBtn.Click += async (s, e) => await RunUiActionAsync("restore", rpBtn, () => CreateRestorePointNowAsync());
            actionsStack.Children.Add(rpBtn);

            _otaBtn = CreateStyledButton("Actualizaciones", false);
            _otaBtn.Margin = new Thickness(0, 0, 6, 0);
            _otaBtn.Click += (s, e) => ShowOtaUpdateDialog();
            actionsStack.Children.Add(_otaBtn);

            _themeBtn = CreateStyledButton(_isDark ? "Modo claro" : "Modo oscuro", false);
            _themeBtn.Margin = new Thickness(0, 0, 8, 0);
            _themeBtn.Click += (s, e) =>
            {
                _isDark = !_isDark;
                SaveUiPreferences();
                UpdateThemeBrushes();
                _themeBtn.Content = _isDark ? "Modo claro" : "Modo oscuro";
                TriggerLogoGlitch();
            };
            actionsStack.Children.Add(_themeBtn);
            rightContainer.Children.Add(actionsStack);

            // Separador vertical sutil
            Border titleSep = new Border
            {
                Width = 1,
                Height = 22,
                Background = BorderSubtle,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(4, 0, 8, 0)
            };
            rightContainer.Children.Add(titleSep);

            // Controles Integrados de Ventana (Minimizar, Restaurar/Maximizar, Cerrar)
            StackPanel winControlsStack = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Stretch };
            _minBtn = CreateWindowControlButton(GlyphMinimize, "Minimizar", () => this.WindowState = WindowState.Minimized);
            _maxBtn = CreateWindowControlButton(GlyphMaximize, "Maximizar", () =>
            {
                this.WindowState = (this.WindowState == WindowState.Maximized) ? WindowState.Normal : WindowState.Maximized;
            });
            UpdateMaximizeButton();
            _closeBtn = CreateWindowControlButton(GlyphClose, "Cerrar", () => this.Close(), true);

            winControlsStack.Children.Add(_minBtn);
            winControlsStack.Children.Add(_maxBtn);
            winControlsStack.Children.Add(_closeBtn);
            rightContainer.Children.Add(winControlsStack);

            Grid.SetColumn(rightContainer, 2);
            topGrid.Children.Add(rightContainer);
            topBar.Child = topGrid;
            Grid.SetRow(topBar, 0);
            _rootGrid.Children.Add(topBar);

            // 2. CUERPO CENTRAL
            Grid bodyGrid = new Grid();
            _network = new GraphiteNetwork { Dark = _isDark, IsScrollActive = () => _deferredCards.Count > 0 || Stopwatch.GetTimestamp() < _pauseNetworkUntil };
            Grid.SetColumn(_network, 1);
            bodyGrid.Children.Add(_network);
            bodyGrid.MouseMove += (s, e) => { if (MotionAllowed && _network.Running) _network.SetPointer(e.GetPosition(_network)); };
            bodyGrid.MouseLeave += (s, e) => _network.SetPointer(null);
            _sidebarScrim = new Border { Background = Brushes.Black, Opacity = 0.28, Visibility = Visibility.Collapsed };
            Grid.SetColumnSpan(_sidebarScrim, 2);
            Panel.SetZIndex(_sidebarScrim, 15);
            _sidebarScrim.MouseLeftButtonUp += (s, e) => { if (!_sidebarCollapsed) ToggleSidebar(); };
            bodyGrid.Children.Add(_sidebarScrim);
            _sidebarColumn = new ColumnDefinition { Width = new GridLength(248) };
            bodyGrid.ColumnDefinitions.Add(_sidebarColumn);
            bodyGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            Border sidebarBorder = new Border
            {
                Background = BgSidebar,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(0, 0, 1, 0),
                Padding = new Thickness(14, 24, 14, 18)
            };

            _sidebarBorder = sidebarBorder;
            DockPanel sidebarDock = new DockPanel { LastChildFill = true };
            _sidebarToggle = new Button { Cursor = Cursors.Hand, Foreground = TextSecondary, Margin = new Thickness(0, 0, 0, 12) };
            _sidebarToggle.SetResourceReference(FrameworkElement.StyleProperty, "NavButton");
            _sidebarToggle.Click += (s, e) => ToggleSidebar();
            DockPanel.SetDock(_sidebarToggle, Dock.Top);
            sidebarDock.Children.Add(_sidebarToggle);
            _motionToggle = new Button { Cursor = Cursors.Hand, Foreground = TextSecondary, Margin = new Thickness(0, 12, 0, 0) };
            _motionToggle.SetResourceReference(FrameworkElement.StyleProperty, "NavButton");
            _motionToggle.Click += (s, e) => { _reduceMotion = !_reduceMotion; UpdateMotionPreference(); SaveUiPreferences(); };
            DockPanel.SetDock(_motionToggle, Dock.Bottom);
            sidebarDock.Children.Add(_motionToggle);
            StackPanel navStack = new StackPanel();
            _navButtons.Clear();

            AddNavGroupLabel(navStack, "DIAGNÓSTICO");
            AddNavButton(navStack, "hardware", "Hardware");

            AddNavGroupLabel(navStack, "CONFIGURACIÓN");
            AddNavButton(navStack, "winutil", "WinUtil");
            AddNavButton(navStack, "ceito", "Ceito");

            AddNavGroupLabel(navStack, "HERRAMIENTAS");
            AddNavButton(navStack, "apps", "Software");
            AddNavButton(navStack, "monitor", "Actividad");

            AddNavGroupLabel(navStack, "RECUPERACIÓN");
            AddNavButton(navStack, "safety", "Seguridad");

            Border infoBox = new Border
            {
                Background = BgSurface,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(14),
                Padding = new Thickness(13)
            };
            StackPanel infoStack = new StackPanel();
            infoStack.Children.Add(new TextBlock
            {
                Text = "MURO NEGRO",
                Foreground = CyberCyanBrush,
                FontWeight = FontWeights.Bold,
                FontFamily = new FontFamily("Consolas"),
                FontSize = 10.5
            });
            infoStack.Children.Add(new TextBlock
            {
                Text = "Revisa el impacto antes de aplicar cambios.",
                Foreground = TextSecondary,
                TextWrapping = TextWrapping.Wrap,
                FontSize = 11,
                Margin = new Thickness(0, 6, 0, 0)
            });
            infoBox.Child = infoStack;
            _expandedSidebarElements.Add(infoBox);
            DockPanel.SetDock(infoBox, Dock.Bottom);
            sidebarDock.Children.Add(infoBox);
            var navScroll = CreateSmoothScroller();
            navScroll.Content = navStack;
            navScroll.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            navScroll.HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled;
            navScroll.Margin = new Thickness(0, 0, 0, 16);
            sidebarDock.Children.Add(navScroll);

            sidebarBorder.Child = sidebarDock;
            Grid.SetColumn(sidebarBorder, 0);
            Grid.SetColumnSpan(sidebarBorder, 2);
            sidebarBorder.HorizontalAlignment = HorizontalAlignment.Left;
            Panel.SetZIndex(sidebarBorder, 20);
            bodyGrid.Children.Add(sidebarBorder);

            _mainScroll = CreateSmoothScroller();
            _mainScroll.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            _mainScroll.HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled;
            _mainScroll.Padding = new Thickness(28, 24, 24, 24);
            Grid.SetColumn(_mainScroll, 1);
            bodyGrid.Children.Add(_mainScroll);

            Grid.SetRow(bodyGrid, 1);
            _rootGrid.Children.Add(bodyGrid);

            // 3. BARRA INFERIOR DE ESTADO
            Border footerBorder = new Border
            {
                Background = BgSidebar,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(18, 0, 18, 0)
            };
            DockPanel footerDock = new DockPanel { LastChildFill = false };
            _statusText = new TextBlock
            {
                Foreground = TextSecondary,
                VerticalAlignment = VerticalAlignment.Center,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold
            };
            DockPanel.SetDock(_statusText, Dock.Left);
            footerDock.Children.Add(_statusText);

            StackPanel footerRight = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _taskText = new TextBlock
            {
                Text = "Sin tareas en cola",
                Foreground = TextSecondary,
                VerticalAlignment = VerticalAlignment.Center,
                FontSize = 12,
                Margin = new Thickness(0, 0, 12, 0)
            };
            footerRight.Children.Add(_taskText);
            _footerProgress = new ProgressBar { Width = 90, Height = 4, Maximum = 100, Foreground = CyberCyanBrush, Background = BgElevated, BorderThickness = new Thickness(0), VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0), Visibility = Visibility.Collapsed };
            footerRight.Children.Add(_footerProgress);

            Button consoleJumpBtn = CreateStyledButton("Actividad ↗", false);
            consoleJumpBtn.Padding = new Thickness(10, 4, 10, 4);
            consoleJumpBtn.Click += (s, e) => { if (_activeTab != "monitor") SwitchTab("monitor"); };
            footerRight.Children.Add(consoleJumpBtn);

            DockPanel.SetDock(footerRight, Dock.Right);
            footerDock.Children.Add(footerRight);
            footerBorder.Child = footerDock;
            Grid.SetRow(footerBorder, 2);
            _rootGrid.Children.Add(footerBorder);

            _rootBorder = new Border
            {
                Background = BgApp,
                Padding = (this.WindowState == WindowState.Maximized) ? new Thickness(7) : new Thickness(0),
                Child = _rootGrid
            };
            Content = _rootBorder;
            ApplySidebarState();
            UpdateNavSelection();
        }

        private void AddNavGroupLabel(StackPanel parent, string text)
        {
            var label = new TextBlock
            {
                Text = text,
                Foreground = TextSecondary,
                FontSize = 9.2,
                FontFamily = new FontFamily("Consolas"),
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(10, 10, 6, 6)
            };
            _expandedSidebarElements.Add(label);
            parent.Children.Add(label);
        }

        private static readonly FontFamily NavIconFont = new FontFamily("Segoe Fluent Icons, Segoe MDL2 Assets");
        private static readonly Dictionary<string, string> NavGlyphs = new Dictionary<string, string>
        {
            { "hardware", "" },     // System (PC)
            { "winutil", "" }, // LightningBolt
            { "ceito", "" },      // Lock
            { "apps", "" },         // Download
            { "monitor", "" },      // Diagnostic (activity)
            { "safety", "" }        // UpdateRestore
        };

        // Collapsed rail: icon centred over a short label. Expanded: icon and label in a row.
        private UIElement NavContent(string glyph, string text, bool collapsed)
        {
            var icon = new TextBlock { Text = glyph, FontFamily = NavIconFont, FontSize = collapsed ? 18 : 16, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
            var panel = new StackPanel { Orientation = collapsed ? Orientation.Vertical : Orientation.Horizontal, HorizontalAlignment = collapsed ? HorizontalAlignment.Center : HorizontalAlignment.Left };
            panel.Children.Add(icon);
            if (string.IsNullOrEmpty(text)) return panel;
            var label = new TextBlock { Text = text, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
            if (collapsed) { label.FontSize = 10; label.FontWeight = FontWeights.Normal; label.Margin = new Thickness(0, 4, 0, 0); label.HorizontalAlignment = HorizontalAlignment.Center; label.MaxWidth = 60; } // regular weight: the active tab must not truncate
            else { label.FontSize = 12.5; label.Margin = new Thickness(12, 0, 0, 0); icon.Width = 22; }
            panel.Children.Add(label);
            return panel;
        }

        private void AddNavButton(StackPanel parent, string tabKey, string label)
        {
            string title = Regex.Replace(label, @"^[^\p{L}]+", "");
            Button btn = new Button
            {
                Tag = new[] { NavGlyphs[tabKey], title },
                Margin = new Thickness(0, 2, 0, 2),
                Cursor = Cursors.Hand,
                Foreground = TextSecondary
            };
            btn.SetResourceReference(FrameworkElement.StyleProperty, "NavButton");
            System.Windows.Automation.AutomationProperties.SetName(btn, title);
            ToolTip navigationTip = new ToolTip { Content = title, PlacementTarget = btn, Placement = PlacementMode.Right };
            ToolTipService.SetInitialShowDelay(btn, 350);
            ToolTipService.SetShowDuration(btn, 1000);
            ToolTipService.SetBetweenShowDelay(btn, 350);
            btn.ToolTip = navigationTip;
            btn.Click += (s, e) => { navigationTip.IsOpen = false; if (_activeTab != tabKey) SwitchTab(tabKey); if (!_sidebarCollapsed) ToggleSidebar(); };
            _navButtons[tabKey] = btn;
            parent.Children.Add(btn);
        }

        private void UpdateNavSelection()
        {
            foreach (var kv in _navButtons)
            {
                bool active = kv.Key == _activeTab;
                if (kv.Value.Background == (active ? BgElevated : Brushes.Transparent)) continue;
                kv.Value.Background = active ? BgElevated : Brushes.Transparent;
                kv.Value.Foreground = active ? CyberCyanBrush : TextSecondary;
                kv.Value.BorderBrush = active ? AccentBrush : Brushes.Transparent;
                kv.Value.FontWeight = active ? FontWeights.Bold : FontWeights.Normal;
            }
        }

        private long _pauseNetworkUntil;
        private readonly Dictionary<string, Grid> _cachedPages = new Dictionary<string, Grid>();

        private void SwitchTab(string tabKey)
        {
            bool changed = _activeTab != tabKey;
            // Ceito's warning is shown every time the section is entered, not once per session.
            if (tabKey != "ceito")
            {
                _ceitoUnlocked = false; _ceitoStep = 0; _ceitoConfirmed = false; _ceitoDirection = 1;
                if (_ceitoRestoreStatus != null) SetRestorePointState(_restorePointRecord, _restorePointStatus, null);
            }
            _activeTab = tabKey;
            UpdateAmbientMotion();
            UpdateNavSelection();
            if (changed && _pendingSearchId == null && tabKey != "ceito" && _cachedPages.ContainsKey(tabKey))
            {
                ResetPageControls();
                // Coalesce rapid navigation before WPF reparents a live visual tree.
                if (_mainScroll.IsLoaded)
                {
                    int generation = _deferredGeneration;
                    Dispatcher.BeginInvoke(DispatcherPriority.DataBind, new Action(() =>
                    {
                        if (generation == _deferredGeneration) ShowCachedPage();
                    }));
                }
                else ShowCachedPage();
            }
            else RenderCurrentTab();
            _pauseNetworkUntil = Stopwatch.GetTimestamp() + Stopwatch.Frequency * 160 / 1000;
        }

        private void ShowCachedPage()
        {
            Grid page;
            if (!_cachedPages.TryGetValue(_activeTab, out page)) { RenderCurrentTab(); return; }
            _sectionSearch = page.Tag as TextBox;
            if (_activeTab == "monitor") ((Action)page.Tag)();
            MountPage(page);
            _mainScroll.ScrollToTop();
            _lastRenderedTab = _activeTab;
            _lastRenderedReady = true;
            UpdateActivityPanel();
        }

        private void MountPage(Grid page)
        {
            StopEntrances();
            _motionPage = null;
            _pageMotionCards.Clear();
            _mainScroll.Content = page;
        }

        // ====================================================================
        // BUSCADOR GLOBAL CENTRADO (OMNIBOX CTRL+K)
        // ====================================================================
        private void OnOmniboxTextChanged(object sender, TextChangedEventArgs e)
        {
            string q = (_omniboxInput.Text ?? "").Trim().ToLowerInvariant();
            if (string.IsNullOrEmpty(q))
            {
                _omniboxPopup.IsOpen = false;
                return;
            }

            _omniboxResultsPanel.Children.Clear();
            _omniboxItems.Clear();
            _omniboxSelected = -1;
            int count = 0;

            if (_hardware != null)
            {
                var chassis = GetDict(_hardware, "chassis");
                var mb = GetDict(_hardware, "motherboard");
                var cpu = GetDict(_hardware, "cpu");
                var mem = GetDict(_hardware, "memory");
                var bat = GetDict(_hardware, "battery");

                var hwItems = new[]
                {
                    new { Title = "Serial BIOS / Service Tag: " + GetStr(chassis, "serialNumber"), Sub = GetStr(chassis, "manufacturer") + " " + GetStr(chassis, "model") + " (" + GetStr(chassis, "deviceType") + ")", Key = "serial bios service tag sku uuid modelo chasis" },
                    new { Title = "Placa Base: " + GetStr(mb, "manufacturer") + " " + GetStr(mb, "product"), Sub = "BIOS " + GetStr(mb, "biosVersion") + " • " + GetStr(mb, "bootMode") + " • " + GetStr(mb, "tpmVersion"), Key = "placa base motherboard bios uefi tpm secure boot" },
                    new { Title = "CPU: " + GetStr(cpu, "name"), Sub = GetStr(cpu, "physicalCores") + " Núcleos / " + GetStr(cpu, "logicalThreads") + " Hilos • Socket " + GetStr(cpu, "socket"), Key = "cpu procesador ryzen intel nucleos hilos cache" },
                    new { Title = "Memoria RAM: " + GetStr(mem, "totalGb") + " GB " + GetStr(mem, "memoryType") + " @ " + GetStr(mem, "speedMhz") + " MHz", Sub = GetStr(mem, "channelMode") + " (" + GetStr(mem, "occupiedSlots") + "/" + GetStr(mem, "totalSlots") + " Slots)", Key = "ram memoria slot dimm ddr4 ddr5 hynix samsung" },
                    new { Title = "Batería: Salud " + GetStr(bat, "healthPercent") + "% (Desgaste " + GetStr(bat, "wearLevelPercent") + "%)", Sub = "Diseño: " + GetStr(bat, "designedCapacityMwh") + " mWh vs Actual: " + GetStr(bat, "fullChargedCapacityMwh") + " mWh", Key = "bateria wear desgaste salud mwh laptop" }
                };

                foreach (var h in hwItems)
                {
                    if (h.Title.ToLowerInvariant().Contains(q) || h.Sub.ToLowerInvariant().Contains(q) || h.Key.Contains(q))
                    {
                        AddOmniboxResultItem(h.Title, h.Sub, "Hardware", () => SwitchTab("hardware"));
                        if (++count >= 9) break;
                    }
                }
            }

            foreach (var t in _tweaks.Where(TweakAvailable))
            {
                if (count >= 10) break;
                string title = GetStr(t, "shortTitle");
                if (string.IsNullOrEmpty(title)) title = GetStr(t, "title");
                string desc = GetStr(t, "summary");
                if (string.IsNullOrEmpty(desc)) desc = GetStr(t, "description");
                string sub = GetStr(t, "subcategory");
                if (TweakMatchesQuery(t, q))
                {
                    string cat = IsFrozen(t) ? "ceito" : "winutil";
                    string risk = GetStr(t, "riskLevel").ToLowerInvariant();
                    string riskBadge = risk == "high" ? "Riesgo alto" : risk == "medium" ? "Riesgo medio" : "Riesgo bajo";
                    string tweakId = GetStr(t, "id");
                    AddOmniboxResultItem(title, sub + " — " + desc, riskBadge, () => OpenSearchTarget(cat, tweakId));
                    count++;
                }
            }

            foreach (var a in _apps)
            {
                if (count >= 12) break;
                string name = GetStr(a, "name");
                string desc = GetStr(a, "description");
                string wg = GetStr(a, "wingetId");
                if (name.ToLowerInvariant().Contains(q) || desc.ToLowerInvariant().Contains(q) || wg.ToLowerInvariant().Contains(q))
                {
                    string appId = GetStr(a, "id");
                    AddOmniboxResultItem(name, GetStr(a, "category") + " • " + wg, "Software", () =>
                    {
                        OpenSearchTarget("apps", appId);
                    });
                    count++;
                }
            }

            if (count == 0)
            {
                _omniboxResultsPanel.Children.Add(new TextBlock
                {
                    Text = "Sin resultados para \"" + _omniboxInput.Text + "\"",
                    Foreground = TextSecondary,
                    Margin = new Thickness(8)
                });
            }

            _omniboxPopup.IsOpen = true;
            SelectOmniboxResult(_omniboxItems.Count > 0 ? 0 : -1);
        }

        // Title, short title, summary, description, subcategory and the catalog's tags ("candy crush", "bloatware").
        internal static bool TweakMatchesQuery(Dictionary<string, object> t, string query)
        {
            string q = (query ?? "").Trim().ToLowerInvariant();
            if (q.Length == 0) return false;
            var fields = new[] { "title", "shortTitle", "summary", "description", "subcategory" }.Select(k => t.ContainsKey(k) ? Convert.ToString(t[k]) : "");
            object tags;
            if (t.TryGetValue("tags", out tags) && tags is IEnumerable && !(tags is string)) fields = fields.Concat(((IEnumerable)tags).Cast<object>().Select(Convert.ToString));
            return fields.Any(f => !string.IsNullOrEmpty(f) && f.ToLowerInvariant().Contains(q));
        }

        private void OnOmniboxKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Down || e.Key == Key.Up)
            {
                if (!_omniboxPopup.IsOpen) OnOmniboxTextChanged(_omniboxInput, null);
                if (_omniboxItems.Count > 0) SelectOmniboxResult((_omniboxSelected + (e.Key == Key.Down ? 1 : -1) + _omniboxItems.Count) % _omniboxItems.Count);
                e.Handled = true;
            }
            else if (e.Key == Key.Enter && _omniboxPopup.IsOpen && _omniboxSelected >= 0)
            {
                _omniboxItems[_omniboxSelected].RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                e.Handled = true;
            }
        }

        private void SelectOmniboxResult(int index)
        {
            _omniboxSelected = index;
            for (int i = 0; i < _omniboxItems.Count; i++)
            {
                _omniboxItems[i].Background = i == index ? BgElevated : Brushes.Transparent;
                _omniboxItems[i].BorderBrush = i == index ? CyberCyanBrush : Brushes.Transparent;
            }
            if (index >= 0) _omniboxItems[index].BringIntoView();
        }

        private void OpenSearchTarget(string tab, string id)
        {
            _pendingSearchId = id;
            if (tab == "apps") { _appCategoryScope = "Todas"; _appSearchText = ""; }
            else _tweakSearchText = "";
            SwitchTab(tab);
        }

        private void AddOmniboxResultItem(string title, string subtitle, string badge, Action onClick)
        {
            Button itemBorder = new Button
            {
                Background = Brushes.Transparent,
                BorderBrush = Brushes.Transparent,
                BorderThickness = new Thickness(1),
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                Padding = new Thickness(10, 7, 10, 7),
                Cursor = Cursors.Hand
            };
            int index = _omniboxItems.Count;
            itemBorder.MouseEnter += (s, e) => SelectOmniboxResult(index);
            itemBorder.GotKeyboardFocus += (s, e) => SelectOmniboxResult(index);
            System.Windows.Automation.AutomationProperties.SetName(itemBorder, title + ". " + badge);

            DockPanel dp = new DockPanel();
            Border pill = CreateBadge(badge, "low");
            pill.Background = BgElevated;
            pill.BorderBrush = BorderSubtle;
            ((TextBlock)pill.Child).Foreground = TextSecondary;
            DockPanel.SetDock(pill, Dock.Right);
            dp.Children.Add(pill);

            StackPanel sp = new StackPanel();
            sp.Children.Add(new TextBlock { Text = title, Foreground = TextPrimary, FontWeight = FontWeights.SemiBold, FontSize = 12.8, TextWrapping = TextWrapping.Wrap });
            sp.Children.Add(new TextBlock { Text = subtitle, Foreground = TextSecondary, FontSize = 11.2, TextTrimming = TextTrimming.CharacterEllipsis });
            dp.Children.Add(sp);

            itemBorder.Content = dp;
            itemBorder.Click += (s, e) =>
            {
                _omniboxPopup.IsOpen = false;
                _omniboxInput.Text = "";
                onClick();
                _omniboxInput.Focus();
            };
            _omniboxItems.Add(itemBorder);
            _omniboxResultsPanel.Children.Add(itemBorder);
        }

        // ====================================================================
        // RENDERIZADO CENTRAL DE CADA MÓDULO
        // ====================================================================
        private void ResetPageControls()
        {
            SetCeitoMotion(false);
            _ceitoWaitRotation = null;
            // A page left mid-batch must never be served with missing rows.
            if (_deferredCards.Count > 0 && _lastRenderedTab != null) _cachedPages.Remove(_lastRenderedTab);
            _deferredCards.Clear();
            _deferredGeneration++;
            _sectionSearch = null;
            if (!_cachedPages.ContainsKey("winutil"))
            {
                _syncWinUtilPreferences = null;
                _winutilLeftovers = null;
                _tweakCardUpdaters.Clear();
                _winutilCheckboxes.Clear();
                _winutilProfileButtons.Clear();
                _winutilAppxBtn = null;
                _winutilApplySelectedBtn = null;
                _winutilRevertSelectedBtn = null;
                _winutilSelectionSummary = null;
            }
            if (!_cachedPages.ContainsKey("apps"))
            {
                _installSelectedButton = null;
                _upgradeAllButton = null;
                _cancelSoftwareButton = null;
                _softwareBatchBar = null;
                _softwareBatchSummary = null;
                _clearSoftwareSelectionButton = null;
                _appInstallButtons.Clear();
                _appCheckboxes.Clear();
                _appCards.Clear();
            }
            _activityLogRows = null; _activityLogScroll = null; _activityLogEmpty = null; _activityOpsPanel = null; _activitySummary = null;
            _monitorProcessPanel = null; _monitorProcessTitle = null;
            _monitorProcessMemoryLabels.Clear();
        }

        private void RenderCurrentTab()
        {
            if (_mainScroll == null) return;
            _cachedPages.Remove(_activeTab);
            // Ceito shares the WinUtil controls and must always reopen at the warning.
            if (_activeTab == "ceito" && _ceitoUnlocked) _cachedPages.Remove("winutil");
            double previousOffset = _mainScroll.VerticalOffset;
            bool sameSection = _lastRenderedTab == _activeTab;
            bool restoreSearch = sameSection && _sectionSearch != null && _sectionSearch.IsKeyboardFocusWithin;
            int selectionStart = restoreSearch ? _sectionSearch.SelectionStart : 0;
            int selectionLength = restoreSearch ? _sectionSearch.SelectionLength : 0;
            ResetPageControls();

            UIElement content = null;
            string moduleKey = CurrentModuleKey();
            // Refreshes of the same section and jumps to a search result keep every card in place (scroll position, BringIntoView).
            _pageCardBudget = sameSection || _pendingSearchId != null ? int.MaxValue : _activeTab == "apps" ? 8 : 4;
            bool winUtilError = _activeTab == "winutil" && !_loadedModules.Contains(moduleKey) &&
                (_readErrors.ContainsKey("winutil") || _readErrors.ContainsKey(moduleKey));
            if (winUtilError)
            {
                Button retry = CreateStyledButton("Intentar de nuevo", false);
                retry.Click += async (s, e) => await RetryReadAsync("winutil");
                content = CreateBanner("Lectura interrumpida", "No se pudo leer el estado de los ajustes de Windows.", retry);
            }
            else if (moduleKey != "hardware" && !_loadedModules.Contains(moduleKey))
                content = _activeTab == "winutil" ? CreateBanner("WinUtil", "Ajustes y preferencias de Windows.") :
                    CreateBanner(_readErrors.ContainsKey(moduleKey) ? "Lectura interrumpida" : "Preparando módulo", "El contenido estará disponible al completar la lectura. Puedes seguir navegando.");
            else switch (_activeTab)
            {
                case "hardware":
                    content = BuildHardwareView();
                    break;
                case "winutil":
                    content = BuildWinUtilView();
                    break;
                case "ceito":
                    content = BuildCeitoView();
                    break;
                case "apps":
                    content = BuildAppsView();
                    break;
                case "monitor":
                    content = BuildMonitorView();
                    break;
                case "safety":
                    content = BuildSafetyView();
                    break;
            }

            _pageCardBudget = int.MaxValue;
            if (_deferredCards.Count > 0)
            {
                int generation = _deferredGeneration;
                Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(() => FlushDeferredCards(generation)));
            }
            if (content != null)
            {
                Grid centeredWrap = new Grid
                {
                    MaxWidth = 1360,
                    HorizontalAlignment = HorizontalAlignment.Stretch
                };
                centeredWrap.Children.Add(content);
                MountPage(centeredWrap);
                if (sameSection) _mainScroll.ScrollToVerticalOffset(previousOffset);
                else _mainScroll.ScrollToTop();
                if (restoreSearch && _sectionSearch != null)
                {
                    TextBox search = _sectionSearch;
                    Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() =>
                    {
                        if (_mainScroll.Content != centeredWrap) return;
                        search.Focus(); search.Select(Math.Min(selectionStart, search.Text.Length), Math.Min(selectionLength, search.Text.Length - Math.Min(selectionStart, search.Text.Length)));
                    }));
                }
                bool ready = moduleKey == "hardware" ? _hardware != null : _loadedModules.Contains(moduleKey);
                if (ready && _activeTab != "ceito" && (_activeTab != "winutil" || _hardware != null) && !_readErrors.ContainsKey(moduleKey))
                {
                    centeredWrap.Tag = _activeTab == "monitor" ? (object)CaptureMonitorControls() : _sectionSearch;
                    _cachedPages[_activeTab] = centeredWrap;
                }
                if ((_activeTab != "ceito" || _ceitoUnlocked) && (_lastRenderedTab != _activeTab || (!_lastRenderedReady && ready)))
                {
                    Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() => AnimatePage(centeredWrap)));
                }
                _lastRenderedTab = _activeTab;
                _lastRenderedReady = ready;
                string target = _pendingSearchId;
                if (target != null && (ready || _readErrors.ContainsKey(moduleKey) || winUtilError))
                    Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() =>
                    {
                        if (_mainScroll.Content != centeredWrap || _pendingSearchId != target) return;
                        _pendingSearchId = null;
                        var match = FindSearchTarget(centeredWrap, target);
                        if (match != null) match.BringIntoView();
                    }));
            }
            if (!winUtilError && !_loadedModules.Contains(moduleKey) && !_readErrors.ContainsKey(moduleKey))
                LoadModuleAsync(moduleKey);
            UpdateActivityPanel();
        }

        // --------------------------------------------------------------------
        // MÓDULO A: AUDITORÍA PROFUNDA DE HARDWARE
        // --------------------------------------------------------------------
        private UIElement BuildHardwareView()
        {
            StackPanel root = new StackPanel();

            if (_hardware == null)
            {
                if (!_readTasks.ContainsKey("hardware") && _readErrors.ContainsKey("hardware"))
                {
                    var notice = new WrapPanel { Margin = new Thickness(0, 0, 0, 14) };
                    notice.Children.Add(new TextBlock
                    {
                        Text = "No se pudo completar la auditoría de hardware.",
                        Foreground = TextSecondary, TextWrapping = TextWrapping.Wrap,
                        VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0)
                    });
                    Button retry = CreateStyledButton("Re-escanear", false);
                    retry.Click += async (s, e) => await RetryReadAsync("hardware");
                    notice.Children.Add(retry);
                    var recovery = CreateCardContainer();
                    recovery.Child = notice;
                    root.Children.Add(recovery);
                }
                return root;
            }

            var chassis = GetDict(_hardware, "chassis");
            var mb = GetDict(_hardware, "motherboard");
            var cpu = GetDict(_hardware, "cpu");
            var mem = GetDict(_hardware, "memory");
            var bat = GetDict(_hardware, "battery");
            var osNet = GetDict(_hardware, "osNetwork");
            var storageList = ConvertToDictList(_hardware.ContainsKey("storage") ? _hardware["storage"] : null);
            var gpuList = ConvertToDictList(_hardware.ContainsKey("gpus") ? _hardware["gpus"] : null);

            bool laptop = GetBool(chassis, "isLaptop");
            string windows = (GetStr(osNet, "caption") + " " + GetStr(osNet, "displayVersion")).Trim();
            string buildNum = GetStr(osNet, "buildNumber");
            string uptime = GetStr(osNet, "uptime");
            string certs = GetStr(mb, "secureBootCerts");
            string sbState = GetStr(mb, "secureBoot");
            bool sbActive = sbState.IndexOf("Activ", StringComparison.OrdinalIgnoreCase) >= 0 || sbState.IndexOf("Habilit", StringComparison.OrdinalIgnoreCase) >= 0;
            bool certOk = certs.IndexOf("Actualiz", StringComparison.OrdinalIgnoreCase) >= 0;
            string tpmText = GetStr(mb, "tpmVersion");
            bool tpmOk = tpmText.IndexOf("2.0", StringComparison.OrdinalIgnoreCase) >= 0 || tpmText.IndexOf("Activo", StringComparison.OrdinalIgnoreCase) >= 0 || tpmText.IndexOf("Listo", StringComparison.OrdinalIgnoreCase) >= 0;

            // ── Cabecera Hero estilo Maqueta 1 (icono de equipo + identidad + píldoras + 4 botones en fila)
            var hero = CreateCardContainer();
            hero.Padding = new Thickness(20, 18, 20, 18);
            hero.Margin = new Thickness(0, 0, 0, 14);
            var heroDock = new DockPanel();

            var actions = new WrapPanel { VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(14, 0, 0, 0) };
            var scan = CreateStyledButton("Re-escanear", false);
            scan.IsEnabled = !_readTasks.ContainsKey("hardware");
            scan.Click += async (s, e) =>
            {
                scan.IsEnabled = false;
                try { await RefreshHardwareNativeAsync(); }
                finally { scan.IsEnabled = true; }
            };
            var review = CreateStyledButton("Revisar ajustes", true);
            review.Click += (s, e) => SwitchTab("winutil");
            var copy = CreateStyledButton("Copiar resumen", false);
            copy.ToolTip = "Copiar informe sin datos identificativos";
            copy.Click += (s, e) => CopyHardwareText(RenderHardwareReport("txt", true));
            var exportBtn = CreateExportReportButton();
            foreach (Button button in new[] { scan, review, copy, exportBtn })
            {
                if (button == scan) StyleDashboardButtonEdge(button);
                button.Margin = new Thickness(0, 4, 8, 4);
                actions.Children.Add(button);
            }
            scan.BorderBrush = _scanEdgeBrush;
            DockPanel.SetDock(actions, Dock.Right);
            heroDock.Children.Add(actions);

            var heroLeft = new DockPanel();
            var chassisTile = new Border
            {
                Width = 46, Height = 46, CornerRadius = new CornerRadius(13), BorderThickness = new Thickness(1),
                Background = BentoWellBrush(), Margin = new Thickness(0, 2, 14, 0), VerticalAlignment = VerticalAlignment.Top,
                Child = new TextBlock
                {
                    Text = laptop ? "\uE7F8" : "\uE7F4",
                    FontFamily = NavIconFont, FontSize = 21, Foreground = CyberCyanBrush,
                    HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center
                }
            };
            chassisTile.SetResourceReference(Border.BorderBrushProperty, "MaterialEdge");
            DockPanel.SetDock(chassisTile, Dock.Left);
            heroLeft.Children.Add(chassisTile);

            var identity = new StackPanel();
            identity.Children.Add(new TextBlock
            {
                Text = "TU EQUIPO · AUDITORÍA WMI / SMBIOS · " + GetStr(_hardware, "scannedAt"),
                Foreground = CyberCyanBrush, FontWeight = FontWeights.Bold, FontSize = 10.5, TextWrapping = TextWrapping.Wrap
            });
            var modelText = HardwareValue((GetStr(chassis, "manufacturer") + " " + GetStr(chassis, "model")).Trim(), 21);
            modelText.FontWeight = FontWeights.Bold;
            modelText.Margin = new Thickness(0, 2, 0, 0);
            identity.Children.Add(modelText);

            var metaLine = HardwareValue((laptop ? "Portátil" : "PC de escritorio") + "  •  " + windows + (buildNum.Length > 0 ? " · Build " + buildNum : "") + "  •  Encendido " + uptime, 12);
            metaLine.Margin = new Thickness(0, 4, 0, 0);
            identity.Children.Add(metaLine);

            var pills = new WrapPanel { Margin = new Thickness(0, 10, 0, 0) };
            string bootMode = GetStr(mb, "bootMode");
            var sbPill = CreateBadge((sbActive ? "✓ " : "") + (bootMode.Length > 0 ? bootMode + " · " : "") + "Secure Boot " + (sbActive ? "Activo" : sbState.Length > 0 ? sbState : "n/d"), sbActive ? "low" : "medium");
            sbPill.MaxWidth = 240; sbPill.Margin = new Thickness(0, 0, 6, 4);
            pills.Children.Add(sbPill);

            var certShort = certs.Split(':')[0];
            var certPill = CreateBadge((certOk ? "✓ " : "") + "Certificados 2023: " + certShort, certOk ? "low" : "medium");
            certPill.MaxWidth = 260; certPill.Margin = new Thickness(0, 0, 6, 4);
            pills.Children.Add(certPill);

            if (tpmText.Length > 0)
            {
                var tpmPill = CreateBadge((tpmOk ? "✓ " : "") + tpmText, tpmOk ? "low" : "medium");
                tpmPill.MaxWidth = 220; tpmPill.Margin = new Thickness(0, 0, 6, 4);
                pills.Children.Add(tpmPill);
            }

            string tweaks = _loadedModules.Contains("tweaks") ? _tweakStates.Values.Count(active => active) + " ajustes activos" : "Ajustes sin consultar";
            string restore = _restorePointStatus == "deleted" ? "Punto eliminado" : _restorePointStatus == "ok" ? RestorePointSummary() : "Sin punto verificado";
            var tweakPill = new Border
            {
                Background = BentoWellBrush(), BorderBrush = BorderSubtle, BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6), Padding = new Thickness(9, 4, 9, 4), Margin = new Thickness(0, 0, 6, 4),
                Child = new TextBlock { Text = "Blackwall: " + tweaks, Foreground = TextSecondary, FontSize = 10.5, FontWeight = FontWeights.SemiBold }
            };
            pills.Children.Add(tweakPill);
            var restorePill = new Border
            {
                Background = _restorePointStatus == "deleted" ? RiskHighBg : BentoWellBrush(),
                BorderBrush = _restorePointStatus == "deleted" ? RiskHighText : _restorePointStatus == "ok" ? RiskLowText : BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6), Padding = new Thickness(9, 4, 9, 4), Margin = new Thickness(0, 0, 6, 4),
                Child = new TextBlock { Text = restore, Foreground = _restorePointStatus == "deleted" ? RiskHighText : _restorePointStatus == "ok" ? RiskLowText : TextSecondary, FontSize = 10.5, FontWeight = FontWeights.SemiBold }
            };
            pills.Children.Add(restorePill);
            identity.Children.Add(pills);
            heroLeft.Children.Add(identity);
            heroDock.Children.Add(heroLeft);
            hero.Child = heroDock;
            root.Children.Add(hero);

            // ── Grilla Bento Principal 2×2 (CPU, GPU, RAM + Slots interactivos, Almacenamiento)
            var main = new AdaptiveCardGrid { Columns = 2, MaxColumns = 2, Margin = new Thickness(0, 0, -14, 0) };
            root.Children.Add(main);

            // 1. CPU
            int load = cpu.ContainsKey("loadPercent") ? GetInt(cpu, "loadPercent") : -1;
            var processor = new StackPanel();
            main.Children.Add(BentoCard("Procesador (CPU)", load >= 0 ? "Uso: " + load + "%" : "", processor));
            var cpuTitle = HardwareValue(GetStr(cpu, "name"), 17);
            cpuTitle.FontWeight = FontWeights.Bold;
            cpuTitle.Margin = new Thickness(0, 4, 0, 0);
            processor.Children.Add(cpuTitle);
            var cpuSub = HardwareValue(GetStr(cpu, "architecture") + "  •  " + GetStr(cpu, "socket") + "  •  Virtualización " + (GetBool(cpu, "virtualizationEnabled") ? "habilitada" : "deshabilitada"), 12);
            cpuSub.Margin = new Thickness(0, 3, 0, 8);
            processor.Children.Add(cpuSub);
            double curClk = GetDouble(cpu, "currentClockMhz");
            double maxClk = GetDouble(cpu, "maxClockMhz");
            if (maxClk <= 0) maxClk = curClk;
            double clkFrac = maxClk > 0 ? Math.Min(1.0, Math.Max(0.18, curClk / maxClk)) : 0.65;
            processor.Children.Add(BentoMeterBlock("Frecuencia actual / base", Unit(GetStr(cpu, "currentClockMhz"), "MHz") + (maxClk > 0 && Math.Abs(maxClk - curClk) > 1 ? " / " + maxClk.ToString("0") + " MHz" : ""), clkFrac, false));
            var cpuChips = new UniformGrid { Columns = 3, Margin = new Thickness(0, 10, -8, 0) };
            cpuChips.Children.Add(BentoStatChip("Núcleos / Hilos", GetStr(cpu, "physicalCores") + "F / " + GetStr(cpu, "logicalThreads") + "H"));
            cpuChips.Children.Add(BentoStatChip("Caché L2 / L3", FormatCpuCacheMb(GetStr(cpu, "l2CacheKb")) + " / " + FormatCpuCacheMb(GetStr(cpu, "l3CacheKb"))));
            cpuChips.Children.Add(BentoStatChip("Arquitectura", GetStr(cpu, "architecture")));
            processor.Children.Add(cpuChips);

            // 2. GPU y Pantalla
            var graphics = new StackPanel();
            var primaryGpu = gpuList.Count > 0 ? gpuList[0] : null;
            main.Children.Add(BentoCard("Gráficos (GPU) y Pantalla", primaryGpu == null ? "Sin datos" : GetStr(primaryGpu, "kindLabel"), graphics));
            if (primaryGpu != null)
            {
                var gpuTitle = HardwareValue(GetStr(primaryGpu, "name"), 17);
                gpuTitle.FontWeight = FontWeights.Bold;
                gpuTitle.Margin = new Thickness(0, 4, 0, 0);
                graphics.Children.Add(gpuTitle);

                string monitorStr = GetStr(primaryGpu, "resolution");
                if (primaryGpu.ContainsKey("refreshRateHz") && primaryGpu["refreshRateHz"] is int)
                    monitorStr += (monitorStr.Length > 0 ? " · " : "") + GetStr(primaryGpu, "refreshRateHz") + " Hz";
                string secGpu = gpuList.Count > 1 ? "  •  Secundaria: " + GetStr(gpuList[1], "name") : "";
                var gpuSub = HardwareValue((monitorStr.Length > 0 ? monitorStr : GetStr(primaryGpu, "vendor")) + secGpu, 12);
                gpuSub.Margin = new Thickness(0, 3, 0, 8);
                graphics.Children.Add(gpuSub);

                double vramNum = GetDouble(primaryGpu, "vramGb");
                string vramLabel = primaryGpu.ContainsKey("vramGb") && primaryGpu["vramGb"] is double ? vramNum.ToString("0.##") + " GB" : GetStr(primaryGpu, "vramGb");
                string drvVer = GetStr(primaryGpu, "driverVersion");
                string nvVer = GetStr(primaryGpu, "nvidiaDriver");
                string drvShort = nvVer.Length > 0 ? "NVIDIA " + nvVer : drvVer;
                string drvDate = GetStr(primaryGpu, "driverDate");
                double vramFrac = vramNum > 0 ? Math.Min(1.0, Math.Max(0.22, vramNum / 16.0)) : 0.35;
                graphics.Children.Add(BentoMeterBlock("VRAM y controlador activo", vramLabel + (drvShort.Length > 0 ? " · " + drvShort : ""), vramFrac, true));

                var gpuChips = new UniformGrid { Columns = 3, Margin = new Thickness(0, 10, -8, 0) };
                gpuChips.Children.Add(BentoStatChip("Memoria vídeo", vramLabel));
                gpuChips.Children.Add(BentoStatChip("Driver (Fecha)", drvShort + (drvDate.Length > 0 ? " · " + drvDate : "")));
                gpuChips.Children.Add(BentoStatChip("Monitor activo", monitorStr.Length > 0 ? monitorStr : "Sin datos"));
                graphics.Children.Add(gpuChips);
            }
            else graphics.Children.Add(HardwareValue("No se detectaron adaptadores gráficos.", 12));

            // 3. Memoria RAM y Mapa Interactivo de Ranuras DIMM
            var memory = new StackPanel();
            var modules = ConvertToDictList(mem.ContainsKey("slots") ? mem["slots"] : null);
            int occCount = modules.Count(s => GetBool(s, "occupied"));
            string slotBadge = GetStr(mem, "channelMode");
            if (modules.Count > 0) slotBadge = (slotBadge.Length > 0 ? slotBadge + " · " : "") + occCount + "/" + modules.Count + " Slots";
            main.Children.Add(BentoCard("Memoria RAM y Mapa de Ranuras", slotBadge, memory));

            var capacities = modules.Where(slot => GetBool(slot, "occupied")).Select(slot => GetDouble(slot, "capacityGb")).ToArray();
            double installed = capacities.Length > 0 && capacities.All(capacity => capacity > 0) ? capacities.Sum() : 0;
            string totalRamStr = installed > 0 ? installed.ToString("0.##") : GetStr(mem, "totalGb");
            var ramTitle = HardwareValue(totalRamStr + " GB " + GetStr(mem, "memoryType") + " @ " + Unit(GetStr(mem, "speedMhz"), "MHz"), 17);
            ramTitle.FontWeight = FontWeights.Bold;
            ramTitle.Margin = new Thickness(0, 4, 0, 8);
            memory.Children.Add(ramTitle);

            double usedMem = GetDouble(mem, "usedGb"), availMem = GetDouble(mem, "availableGb"), usagePct = GetDouble(mem, "usagePercent");
            memory.Children.Add(BentoMeterBlock("En uso: " + usedMem.ToString("0.#") + " GB · Disponible: " + availMem.ToString("0.#") + " GB", usagePct.ToString("0") + "% en uso", usagePct / 100.0, false));

            if (modules.Count > 0)
            {
                int slotCols = Math.Max(2, Math.Min(4, modules.Count));
                var slotMap = new UniformGrid { Columns = slotCols, Margin = new Thickness(0, 10, -7, 8) };
                var detailText = new TextBlock { Foreground = TextSecondary, FontSize = 11.2, TextWrapping = TextWrapping.Wrap };
                var detailWell = new Border
                {
                    Background = BentoWellBrush(), BorderBrush = BorderSubtle, BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(10), Padding = new Thickness(10, 7, 10, 7),
                    Cursor = Cursors.Hand, ToolTip = "Clic para copiar el detalle de la ranura", Child = detailText
                };
                detailWell.MouseLeftButtonUp += (s, e) => CopyHardwareText(detailText.Text);

                var slotBorders = new List<Border>();
                Action<int> selectSlot = idx =>
                {
                    for (int k = 0; k < slotBorders.Count; k++)
                    {
                        bool isOcc = GetBool(modules[k], "occupied");
                        slotBorders[k].BorderBrush = k == idx ? CyberCyanBrush : isOcc ? RiskLowText : BorderSubtle;
                        slotBorders[k].Background = k == idx ? WinUtilRowSelectedBrush : BentoWellBrush();
                    }
                    var sel = modules[idx];
                    bool selOcc = GetBool(sel, "occupied");
                    if (!selOcc) detailText.Text = GetStr(sel, "slotName") + " · Ranura libre disponible para expansión.";
                    else
                    {
                        double cap = GetDouble(sel, "capacityGb");
                        int mv = GetInt(sel, "voltageMv");
                        string capText = cap > 0 ? Unit(GetStr(sel, "capacityGb"), "GB") : "Capacidad n/d";
                        string mfr = GetStr(sel, "manufacturer");
                        string part = GetStr(sel, "partNumber").Trim();
                        string bank = GetStr(sel, "bankLabel");
                        detailText.Text = GetStr(sel, "slotName") + (bank.Length > 0 ? " (" + bank + ")" : "") + " · " + capText +
                            (mfr.Length > 0 ? " · " + mfr : "") + (part.Length > 0 ? " " + part : "") +
                            (mv > 0 ? " · " + mv + " mV" : "");
                    }
                };

                int firstOcc = 0;
                for (int idx = 0; idx < modules.Count; idx++)
                {
                    int copyIdx = idx;
                    var slot = modules[idx];
                    bool occupied = GetBool(slot, "occupied");
                    if (occupied && firstOcc == 0 && !GetBool(modules[0], "occupied")) firstOcc = idx;
                    string sName = GetBool(slot, "soldered") ? "Soldada" : GetStr(slot, "slotName");
                    string capVal = !occupied ? "Libre" : GetDouble(slot, "capacityGb") > 0 ? Unit(GetStr(slot, "capacityGb"), "GB") : "Capacidad n/d";
                    string spdVal = !occupied ? "Disponible" : (GetStr(slot, "memType").Length > 0 ? GetStr(slot, "memType") : GetStr(mem, "memoryType")) + " · " + Unit(GetStr(slot, "speedMhz"), "MHz");

                    var sp = new StackPanel();
                    var topRow = new DockPanel();
                    var mark = new TextBlock { Text = occupied ? "✓" : "—", Foreground = occupied ? RiskLowText : TextSecondary, FontSize = 10, FontWeight = FontWeights.Bold };
                    DockPanel.SetDock(mark, Dock.Right);
                    topRow.Children.Add(mark);
                    topRow.Children.Add(new TextBlock { Text = sName, Foreground = TextSecondary, FontSize = 10, FontWeight = FontWeights.Bold, TextTrimming = TextTrimming.CharacterEllipsis });
                    sp.Children.Add(topRow);
                    sp.Children.Add(new TextBlock { Text = capVal, Foreground = TextPrimary, FontSize = 12.5, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 2, 0, 0), Cursor = Cursors.Hand });
                    sp.Children.Add(new TextBlock { Text = spdVal, Foreground = TextSecondary, FontSize = 10, TextTrimming = TextTrimming.CharacterEllipsis });

                    var pill = new Border
                    {
                        Background = BentoWellBrush(), BorderBrush = occupied ? RiskLowText : BorderSubtle, BorderThickness = new Thickness(1),
                        CornerRadius = new CornerRadius(10), Padding = new Thickness(8, 7, 8, 7), Margin = new Thickness(0, 0, 7, 0),
                        Opacity = occupied ? 1.0 : 0.68, Cursor = Cursors.Hand, ToolTip = "Clic para inspeccionar esta ranura", Child = sp
                    };
                    pill.MouseLeftButtonUp += (s, e) => selectSlot(copyIdx);
                    slotBorders.Add(pill);
                    slotMap.Children.Add(pill);
                }
                memory.Children.Add(slotMap);
                memory.Children.Add(detailWell);
                selectSlot(firstOcc);
            }

            // 4. Almacenamiento & S.M.A.R.T.
            var disks = new StackPanel();
            bool allHealthy = storageList.Count > 0 && storageList.All(d => GetStr(d, "healthStatus").IndexOf("Correct", StringComparison.OrdinalIgnoreCase) >= 0 || GetStr(d, "healthStatus").IndexOf("Healthy", StringComparison.OrdinalIgnoreCase) >= 0);
            string diskBadge = (storageList.Count == 1 ? "1 unidad" : storageList.Count + " unidades") + (allHealthy ? " · Salud OK" : "");
            main.Children.Add(BentoCard("Almacenamiento & S.M.A.R.T.", diskBadge, disks));

            var volume = GetDict(_hardware, "systemVolume");
            double volSize = GetDouble(volume, "sizeGb"), volFree = GetDouble(volume, "freeGb");
            string volName = GetStr(volume, "name");
            int diskIdx = 0;
            foreach (var disk in storageList)
            {
                bool isFirst = diskIdx++ == 0;
                double dSize = GetDouble(disk, "sizeGb"), dFree = GetDouble(disk, "freeGb");
                bool showVol = isFirst && volSize > 0 && volume.ContainsKey("freeGb");
                double usedFrac = showVol ? (1.0 - volFree / volSize) : (dSize > 0 && dFree > 0 ? 1.0 - dFree / dSize : 0.0);
                string health = GetStr(disk, "healthStatus");
                string dName = GetStr(disk, "friendlyName");
                string dMeta = GetStr(disk, "busType") + " (" + GetStr(disk, "mediaType") + ")  •  " + GetStr(disk, "partitionStyle") + "  •  " +
                    (showVol ? volFree.ToString("0.#") + " GB libres de " + volSize.ToString("0.#") + " GB" : Unit(GetStr(disk, "sizeGb"), "GB"));

                var itemBody = new StackPanel();
                var dTop = new DockPanel();
                if (health.Length > 0)
                {
                    var hb = CreateBadge(health, health.IndexOf("Correct", StringComparison.OrdinalIgnoreCase) >= 0 || health.IndexOf("Healthy", StringComparison.OrdinalIgnoreCase) >= 0 ? "low" : "medium");
                    DockPanel.SetDock(hb, Dock.Right);
                    dTop.Children.Add(hb);
                }
                var nameWrap = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
                nameWrap.Children.Add(new TextBlock { Text = dName, Foreground = TextPrimary, FontWeight = FontWeights.Bold, FontSize = 12.5, TextWrapping = TextWrapping.Wrap });
                if (showVol && volName.Length > 0)
                {
                    nameWrap.Children.Add(new Border
                    {
                        Background = BgElevated, BorderBrush = BorderSubtle, BorderThickness = new Thickness(1),
                        CornerRadius = new CornerRadius(5), Padding = new Thickness(6, 1, 6, 1), Margin = new Thickness(6, 0, 0, 0),
                        Child = new TextBlock { Text = "Sistema " + volName, Foreground = TextSecondary, FontSize = 10, FontWeight = FontWeights.SemiBold }
                    });
                }
                dTop.Children.Add(nameWrap);
                itemBody.Children.Add(dTop);
                itemBody.Children.Add(new TextBlock { Text = dMeta, Foreground = TextSecondary, FontSize = 11.2, Margin = new Thickness(0, 3, 0, 6), TextWrapping = TextWrapping.Wrap });
                if (usedFrac > 0) itemBody.Children.Add(HardwareMeter(usedFrac, !isFirst));

                var diskWell = new Border
                {
                    Background = BentoWellBrush(), BorderBrush = BorderSubtle, BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(11), Padding = new Thickness(11, 9, 11, 9), Margin = new Thickness(0, 6, 0, 2),
                    Cursor = Cursors.Hand, ToolTip = "Clic para copiar datos de esta unidad", Child = itemBody
                };
                string copyDisk = dName + " · " + dMeta + (health.Length > 0 ? " · Salud: " + health : "");
                diskWell.MouseLeftButtonUp += (s, e) => CopyHardwareText(copyDisk);
                disks.Children.Add(diskWell);
            }
            if (storageList.Count == 0 && volSize > 0 && volume.ContainsKey("freeGb"))
            {
                disks.Children.Add(BentoMeterBlock("Windows " + volName + " · " + volFree.ToString("0.#") + " GB libres de " + volSize.ToString("0.#") + " GB", ((1.0 - volFree / volSize) * 100.0).ToString("0") + "% usado", 1.0 - volFree / volSize, false));
            }

            // ── Tira Bento Inferior de 3 Columnas (Placa/UEFI, Batería/Energía, Windows/Red)
            var strip = new AdaptiveCardGrid { Columns = 3, MaxColumns = 3, Margin = new Thickness(0, 0, -14, 0) };
            root.Children.Add(strip);
            strip.Children.Add(CreateKvCard("Placa Base, UEFI y Seguridad", GetStr(mb, "bootMode"), new[,]
            {
                { "Placa base", (GetStr(mb, "manufacturer") + " " + GetStr(mb, "product")).Trim() },
                { "Versión BIOS", GetStr(mb, "biosVersion") + (GetStr(mb, "biosDate").Length > 0 ? " · " + GetStr(mb, "biosDate") : "") },
                { "Secure Boot", sbState },
                { "Certificados 2023", certs },
                { "Módulo TPM", tpmText }
            }));

            bool battery = GetBool(bat, "present");
            string batBadge = battery ? "Salud: " + GetStr(bat, "healthPercent") + "%" : (laptop ? "Portátil" : "Escritorio");
            var batRows = battery
                ? new[,]
                {
                    { "Plan de energía", GetStr(bat, "powerPlan") },
                    { "Estado actual", GetStr(bat, "status") + " (" + GetStr(bat, "chargePercent") + "%)" },
                    { "Capacidad (Act / Dis)", Unit(GetStr(bat, "fullChargedCapacityMwh"), "mWh") + " / " + Unit(GetStr(bat, "designedCapacityMwh"), "mWh") },
                    { "Desgaste (Wear)", GetStr(bat, "wearLevelPercent") + "% desgastado" },
                    { "Química", GetStr(bat, "chemistry") }
                }
                : new[,]
                {
                    { "Plan de energía", GetStr(bat, "powerPlan") },
                    { "Alimentación", laptop ? "Batería sin datos" : "Alimentación de CA (Escritorio)" }
                };
            var batCard = (Border)CreateKvCard("Batería y Energía", batBadge, batRows);
            if (battery)
            {
                var batStack = batCard.Child as StackPanel;
                if (batStack != null)
                {
                    var batMeter = HardwareMeter(GetDouble(bat, "chargePercent") / 100.0, true);
                    batMeter.Margin = new Thickness(0, 8, 0, 0);
                    batStack.Children.Add(batMeter);
                }
            }
            strip.Children.Add(batCard);

            var adapter = ConvertToDictList(osNet.ContainsKey("adapters") ? osNet["adapters"] : null).FirstOrDefault(n => GetStr(n, "status") == "Up");
            strip.Children.Add(CreateKvCard("Windows y Adaptadores Red", GetStr(osNet, "displayVersion") + (buildNum.Length > 0 ? " · " + buildNum : ""), new[,]
            {
                { "Edición SO", windows },
                { "Uptime / Instalación", uptime + (GetStr(osNet, "installDate").Length > 0 ? " · " + GetStr(osNet, "installDate") : "") },
                { "Adaptador activo", adapter == null ? "Sin conexión" : GetStr(adapter, "name") },
                { "Enlace", adapter == null ? "—" : GetStr(adapter, "linkSpeed") }
            }));

            root.Children.Add(new TextBlock
            {
                Text = "Haz clic en cualquier tarjeta, ranura DIMM o fila para copiar su valor al portapapeles.",
                Foreground = TextSecondary, FontSize = 11, Margin = new Thickness(4, 2, 0, 6)
            });
            return root;
        }

        private UIElement CreateSectionSearch(string value, Action<string> changed)
        {
            var field = new TextBox { Text = value, Background = Brushes.Transparent, Foreground = TextPrimary, CaretBrush = TextPrimary, BorderBrush = BorderSubtle, Padding = new Thickness(14, 10, 14, 10), FontSize = 13, BorderThickness = new Thickness(0), ToolTip = "Filtrar esta sección por nombre o descripción" };
            _sectionSearch = field;
            System.Windows.Automation.AutomationProperties.SetName(field, "Filtrar esta sección");
            var container = new Grid();
            container.Children.Add(field);
            var hint = new TextBlock { Text = "Filtrar por nombre o descripción…", Foreground = TextSecondary, FontSize = 13, Margin = new Thickness(15, 0, 15, 0), VerticalAlignment = VerticalAlignment.Center, IsHitTestVisible = false, Visibility = string.IsNullOrEmpty(value) ? Visibility.Visible : Visibility.Collapsed };
            container.Children.Add(hint);
            field.TextChanged += (s, e) => { hint.Visibility = string.IsNullOrEmpty(field.Text) ? Visibility.Visible : Visibility.Collapsed; changed(field.Text); };
            var frame = new Border { Child = container, Background = BgSurface, BorderBrush = BorderSubtle, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(18), Margin = new Thickness(0, 0, 0, 12) };
            return frame;
        }

        private int _pageCardBudget = int.MaxValue;
        private readonly Queue<KeyValuePair<Panel, UIElement>> _deferredCards = new Queue<KeyValuePair<Panel, UIElement>>();
        private int _deferredGeneration;

        private void FlushDeferredCards(int generation)
        {
            if (generation != _deferredGeneration) return; // a newer page replaced this one
            for (int i = 0; i < 24 && _deferredCards.Count > 0; i++)
            {
                var pending = _deferredCards.Dequeue();
                pending.Key.Children.Add(pending.Value);
            }
            if (_deferredCards.Count > 0) Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(() => FlushDeferredCards(generation)));
        }

        private static string SearchableFieldText(Dictionary<string, object> item, string field)
        {
            object raw;
            if (!item.TryGetValue(field, out raw) || raw == null) return "";
            if (raw is string) return (string)raw;
            if (raw is IEnumerable)
            {
                var parts = new List<string>();
                foreach (object elem in (IEnumerable)raw)
                {
                    var dict = elem as Dictionary<string, object>;
                    if (dict != null)
                    {
                        parts.Add(DictStr(dict, "label"));
                        parts.Add(DictStr(dict, "detail"));
                        parts.Add(DictStr(dict, "id"));
                    }
                    else if (elem != null)
                    {
                        parts.Add(Convert.ToString(elem));
                    }
                }
                return string.Join(" ", parts.Where(s => !string.IsNullOrEmpty(s)));
            }
            return Convert.ToString(raw);
        }

        // Filter existing controls so keyboard composition, focus and action handlers survive each keystroke.
        private Func<string, int> CreateCardFilter(Panel panel, IEnumerable<Dictionary<string, object>> items, Func<Dictionary<string, object>, UIElement> build, params string[] fields)
        {
            var entries = new List<KeyValuePair<UIElement, string>>();
            foreach (var item in items)
            {
                var card = build(item);
                // The first screenful is laid out in the click's frame; the rest joins on the next idle frames.
                if (_pageCardBudget-- > 0) panel.Children.Add(card);
                else _deferredCards.Enqueue(new KeyValuePair<Panel, UIElement>(panel, card));
                entries.Add(new KeyValuePair<UIElement, string>(card, string.Join(" ", fields.Select(field => SearchableFieldText(item, field)))));
            }
            return query =>
            {
                int count = 0;
                foreach (var entry in entries)
                {
                    bool visible = entry.Value.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0;
                    entry.Key.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
                    if (visible) count++;
                }
                return count;
            };
        }

        // WinUtil's presets (preset.json) minus what Blackwall does not ship: no restore-point card (Blackwall always
        // makes and verifies one), no Appx removals, disk wipes, BitLocker, WPBT, UTC or IPv6 changes.
        internal static readonly Dictionary<string, string[]> WinUtilProfiles = BuildWinUtilProfiles();

        private static Dictionary<string, string[]> BuildWinUtilProfiles()
        {
            var minimal = new[] { "debloat_consumer_features", "winutil_services", "debloat_telemetry_diagtrack" };
            var standard = minimal.Concat(new[] { "debloat_activity_history", "debloat_location_tracking", "debloat_delivery_opt_p2p", "winutil_end_task", "winutil_folder_discovery", "privacy_device_metadata", "winutil_widgets" }).ToArray();
            var full = standard.Concat(new[] { "debloat_win11_classic_context_menu", "winutil_background_apps", "winutil_visual_effects", "privacy_edge_quiet", "debloat_copilot_recall_ai" }).ToArray();
            return new Dictionary<string, string[]> { { "Mínimo", minimal }, { "Recomendado", standard }, { "Completo", full } };
        }

        private static readonly Dictionary<string, string> ProfileHints = new Dictionary<string, string>
        {
            { "Mínimo", "Lo justo (preset Minimal de WinUtil): telemetría, funciones de consumidor y servicios en manual." },
            { "Recomendado", "Para la mayoría (preset Standard): lo mínimo más historial de actividad, ubicación, Widgets, descubrimiento de carpetas y más." },
            { "Completo", "Recomendado más menú clásico, apps en segundo plano, efectos visuales, Edge y Recall (preset Advanced, sin desinstalar nada)." }
        };

        // Only what this PC supports and what is not paused or a preference.
        internal List<Dictionary<string, object>> ProfileTweaks(string name)
        {
            return WinUtilProfiles[name].Select(id => _tweaks.FirstOrDefault(t => GetStr(t, "id") == id))
                .Where(t => t != null && !IsFrozen(t) && !IsPreference(t) && TweakAvailable(t)).ToList();
        }

        private readonly HashSet<string> _profileSelection = new HashSet<string>();
        private string _profileSelectionName;
        private HashSet<string> _tweakPartial = new HashSet<string>();
        private readonly Dictionary<string, CheckBox> _winutilCheckboxes = new Dictionary<string, CheckBox>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Button> _winutilProfileButtons = new Dictionary<string, Button>(StringComparer.OrdinalIgnoreCase);
        private Button _winutilAppxBtn;
        private Button _winutilApplySelectedBtn;
        private Button _winutilRevertSelectedBtn;
        private Border _winutilLeftovers;
        private TextBlock _winutilSelectionSummary;

        internal static readonly HashSet<string> ExplorerShellTweaks = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "debloat_win11_classic_context_menu",
            "winutil_folder_discovery",
            "winutil_home_gallery",
            "winutil_end_task",
            "winutil_widgets",
            "winutil_notifications",
            "winutil_visual_effects"
        };

        private void SyncWinUtilSelectionVisuals()
        {
            foreach (var kv in _winutilProfileButtons)
            {
                bool active = string.Equals(_profileSelectionName, kv.Key, StringComparison.OrdinalIgnoreCase);
                kv.Value.Foreground = active ? SilverButtonText : TextPrimary;
                kv.Value.SetResourceReference(Control.BackgroundProperty, active ? "MaterialSilver" : "MaterialButtonSurface");
            }
            if (_winutilAppxBtn != null)
            {
                bool appxActive = _profileSelection.Contains("winutil_remove_microsoft_apps");
                _winutilAppxBtn.Foreground = appxActive ? SilverButtonText : TextPrimary;
                _winutilAppxBtn.SetResourceReference(Control.BackgroundProperty, appxActive ? "MaterialSilver" : "MaterialButtonSurface");
            }
            foreach (var id in _winutilCheckboxes.Keys.ToList())
            {
                Action<bool> updater;
                if (_tweakCardUpdaters.TryGetValue(id, out updater) && updater != null)
                    updater(_tweakStates.ContainsKey(id) && _tweakStates[id]);
            }
            UpdateWinUtilActionBar();
        }

        // Choosing a profile only marks the cards it would change; nothing runs until «Aplicar seleccionados».
        internal void SelectProfile(string name)
        {
            _profileSelection.Clear();
            _profileSelectionName = _profileSelectionName == name ? null : name;
            if (_profileSelectionName != null) foreach (var t in ProfileTweaks(name).Where(t => !IsTweakOn(t))) _profileSelection.Add(GetStr(t, "id"));
            SyncWinUtilSelectionVisuals();
        }

        internal void ClearWinUtilSelection()
        {
            _profileSelection.Clear();
            _profileSelectionName = null;
            SyncWinUtilSelectionVisuals();
        }

        internal void SelectActiveWinUtilTweaks()
        {
            _profileSelection.Clear();
            _profileSelectionName = null;
            foreach (var t in _tweaks.Where(t => GetStr(t, "section") == "winutil" && !IsPreference(t) && !IsFrozen(t) && IsTweakOn(t)))
                _profileSelection.Add(GetStr(t, "id"));
            SyncWinUtilSelectionVisuals();
        }

        internal void ToggleAppXRemovalSelection()
        {
            const string appxId = "winutil_remove_microsoft_apps";
            _profileSelectionName = null;
            if (!_profileSelection.Remove(appxId)) _profileSelection.Add(appxId);
            SyncWinUtilSelectionVisuals();
        }

        internal async Task ApplySelectedTweaksAsync()
        {
            var chosen = _tweaks.Where(t => GetStr(t, "section") == "winutil" && !IsPreference(t) && !IsFrozen(t) && TweakAvailable(t)
                && _profileSelection.Contains(GetStr(t, "id")) && !IsTweakOn(t)).ToList();
            if (chosen.Count == 0)
            {
                SetStatus("No hay ajustes pendientes seleccionados para aplicar", "WinUtil");
                return;
            }
            string label = _profileSelectionName != null ? "Perfil " + _profileSelectionName : "Selección WinUtil";
            await ApplyProfileAsync(label, chosen);
            foreach (var t in chosen)
            {
                string id = GetStr(t, "id");
                if (IsTweakOn(t)) _profileSelection.Remove(id);
            }
            if (_profileSelection.Count == 0) _profileSelectionName = null;
            SyncWinUtilSelectionVisuals();
        }

        internal async Task RevertSelectedTweaksAsync()
        {
            if (!TryBeginSystemChange("Revertir selección WinUtil")) return;
            try
            {
                if (_hardware == null || !_loadedModules.Contains("tweaks")) await RefreshTweaksStateNativeAsync();
                var activeSelected = _tweaks.Where(t => GetStr(t, "section") == "winutil" && !IsPreference(t)
                    && _profileSelection.Contains(GetStr(t, "id")) && IsTweakOn(t)).ToList();
                if (activeSelected.Count == 0)
                {
                    SetStatus("No hay ajustes activos seleccionados para revertir", "WinUtil");
                    return;
                }
                int withoutJournal = activeSelected.Count(t => !_changes.Any(c => GetStr(c, "id") == GetStr(t, "id")));
                if (!_confirmBatchRevert(activeSelected, withoutJournal)) return;
                await RevertTweakBatchAsync(activeSelected, "Revertir selección WinUtil");
                await RefreshTweaksAfterChangeAsync();
                foreach (var t in activeSelected)
                {
                    string id = GetStr(t, "id");
                    if (!IsTweakOn(t)) _profileSelection.Remove(id);
                }
                if (_profileSelection.Count == 0) _profileSelectionName = null;
                SyncWinUtilSelectionVisuals();
            }
            finally { EndSystemChange(); }
        }

        private async Task ApplyProfileAsync(string label, List<Dictionary<string, object>> tweaks)
        {
            if (!TryBeginSystemChange(label)) return;
            try
            {
                // The preview must know what is really applied right now, not what a stale read said.
                await RefreshTweaksStateNativeAsync();
                var chosen = await _confirmApply(label, tweaks);
                if (chosen == null) return;
                await ApplyTweakBatchAsync(chosen, label);
                await RefreshTweaksAfterChangeAsync();
            }
            finally { EndSystemChange(); }
        }

        // One failing tweak no longer aborts the batch or hides behind a success message.
        private async Task ApplyTweakBatchAsync(List<Dictionary<string, object>> batch, string label)
        {
            var failed = new List<string>();
            bool restartExplorer = false;
            var activity = BeginOperation(label, "Optimización", batch.Count);
            foreach (var t in batch)
            {
                StepOperation(activity, GetStr(t, "shortTitle"), true, false);
                string id = GetStr(t, "id");
                try
                {
                    await _executeTweakAction(t, true);
                    if (ExplorerShellTweaks.Contains(id)) restartExplorer = true;
                }
                catch (Exception ex)
                {
                    _tweakActionErrors[id] = ex.Message;
                    failed.Add(GetStr(t, "shortTitle"));
                    AppendLog(GetStr(t, "shortTitle") + ": " + ex.Message, "ERROR");
                }
            }
            if (restartExplorer)
            {
                try
                {
                    await _restartExplorer();
                    AppendLog("Se reinició el Explorador de Windows para aplicar los cambios visuales al instante.", "info", "Optimización");
                }
                catch (Exception ex) { AppendLog("No se pudo reiniciar el Explorador: " + ex.Message, "warn", "Optimización"); }
            }
            CompleteOperation(activity, failed.Count == 0, label + ": " + (batch.Count - failed.Count) + " de " + batch.Count + " aplicadas" + (failed.Count > 0 ? " · fallaron " + string.Join(", ", failed) : ""));
            if (failed.Count > 0) SetStatus(label + ": " + failed.Count + " no se aplicaron (" + string.Join(", ", failed) + ")", "Consulta la consola");
            else SetStatus("● " + label + ": " + batch.Count + " aplicadas", "Completado");
        }

        private async Task RevertTweakBatchAsync(List<Dictionary<string, object>> batch, string label)
        {
            var failed = new List<string>();
            int reverted = 0;
            bool restartExplorer = false;
            var activity = BeginOperation(label, "Optimización", batch.Count);
            foreach (var t in batch)
            {
                StepOperation(activity, GetStr(t, "shortTitle"), true, false);
                string id = GetStr(t, "id");
                // A second undo after consuming the journal would write the catalog defaults.
                if (!IsTweakOn(t)) continue;
                try
                {
                    if (_sessionAccount != null && TouchesUserHive(t)) throw new InvalidOperationException("Blackwall se abrió con otra cuenta.");
                    await _executeTweakAction(t, false);
                    reverted++;
                    if (ExplorerShellTweaks.Contains(id)) restartExplorer = true;
                }
                catch (Exception ex)
                {
                    _tweakActionErrors[id] = ex.Message;
                    failed.Add(GetStr(t, "shortTitle"));
                    AppendLog(GetStr(t, "shortTitle") + ": " + ex.Message, "ERROR");
                }
            }
            if (restartExplorer)
            {
                try
                {
                    await _restartExplorer();
                    AppendLog("Se reinició el Explorador de Windows tras revertir los cambios de interfaz.", "info", "Optimización");
                }
                catch (Exception ex) { AppendLog("No se pudo reiniciar el Explorador: " + ex.Message, "warn", "Optimización"); }
            }
            CompleteOperation(activity, failed.Count == 0, label + ": " + reverted + " de " + batch.Count + " revertidas" + (failed.Count > 0 ? " · fallaron " + string.Join(", ", failed) : ""));
            if (failed.Count > 0) SetStatus(label + ": " + failed.Count + " no se revertieron (" + string.Join(", ", failed) + ")", "Consulta la consola");
            else SetStatus("● " + label + ": " + reverted + " revertidas", "Completado");
        }

        private bool ConfirmBatchRevert(List<Dictionary<string, object>> tweaks, int withoutJournal)
        {
            StackPanel body;
            WrapPanel actions;
            Window dialog = CreateAppDialog("Revertir " + tweaks.Count + (tweaks.Count == 1 ? " ajuste seleccionado" : " ajustes seleccionados"), 560, out body, out actions);
            body.Children.Add(DialogText("Se restaurarán los valores previos de los ajustes seleccionados:", TextPrimary, 12.5));
            var list = new StackPanel();
            foreach (var t in tweaks)
                list.Children.Add(new TextBlock { Text = "• " + TweakName(t), Foreground = TextSecondary, FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 1, 0, 1) });
            body.Children.Add(new ScrollViewer { Content = list, MaxHeight = 260, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Margin = new Thickness(0, 0, 0, 10) });
            if (withoutJournal > 0)
                body.Children.Add(DialogText(withoutJournal + (withoutJournal == 1 ? " ajuste no tiene valores previos guardados" : " ajustes no tienen valores previos guardados") + "; para esos se escribirán los valores del catálogo (y se guardará el estado actual en el registro de cambios).", RiskMedText, 12));
            bool confirmed = false;
            AddDialogButton(actions, "Cancelar", false).Click += (s, e) => dialog.Close();
            AddDialogButton(actions, "Revertir seleccionados", true).Click += (s, e) => { confirmed = true; dialog.Close(); };
            ShowAppDialog(dialog);
            return confirmed;
        }

        private void UpdateWinUtilActionBar()
        {
            var winutilTweaks = _tweaks.Where(t => GetStr(t, "section") == "winutil" && !IsPreference(t)).ToList();
            int toApply = winutilTweaks.Count(t => !IsFrozen(t) && TweakAvailable(t) && _profileSelection.Contains(GetStr(t, "id")) && !IsTweakOn(t));
            int toRevert = winutilTweaks.Count(t => _profileSelection.Contains(GetStr(t, "id")) && IsTweakOn(t));
            if (_winutilApplySelectedBtn != null)
            {
                _winutilApplySelectedBtn.Content = "Aplicar seleccionados (" + toApply + ")";
                _winutilApplySelectedBtn.IsEnabled = toApply > 0;
            }
            if (_winutilRevertSelectedBtn != null)
            {
                _winutilRevertSelectedBtn.Content = "Revertir seleccionados (" + toRevert + ")";
                _winutilRevertSelectedBtn.IsEnabled = toRevert > 0;
            }
            if (_winutilSelectionSummary != null)
            {
                if (_profileSelectionName != null)
                    _winutilSelectionSummary.Text = "Selección «" + _profileSelectionName + "» · " + (toApply == 0 && toRevert == 0 ? "Todo ya aplicado" : toApply + " para aplicar" + (toRevert > 0 ? " · " + toRevert + " para revertir" : ""));
                else if (toApply == 0 && toRevert == 0)
                    _winutilSelectionSummary.Text = "Marca ajustes con las casillas o usa una selección rápida arriba.";
                else
                    _winutilSelectionSummary.Text = toApply + " por aplicar" + (toRevert > 0 ? " · " + toRevert + " activos por revertir" : "");
            }
        }

        private bool _tweakDevicePickerOpen;

        private Button CreateLinkButton(string text)
        {
            var link = new Button
            {
                Content = text,
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                Padding = new Thickness(4, 2, 4, 2),
                MinHeight = 0,
                Foreground = CyberCyanBrush,
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                Cursor = Cursors.Hand,
                VerticalAlignment = VerticalAlignment.Center
            };
            link.SetResourceReference(FrameworkElement.StyleProperty, "FlatButton");
            return link;
        }

        // Common header: title, detected PC, why options are hidden, re-check, reset everything and leftovers.
        private Border BuildTweaksHeader(string title, List<Dictionary<string, object>> section, bool showLeftovers, out StackPanel headStack)
        {
            // Until the PC is identified nothing is "not for this PC": it is just not known yet.
            var hidden = _hardware == null ? new List<Dictionary<string, object>>() : section.Where(t => !GetBool(t, "retired") && !TweakAvailable(t) && !IsTweakOn(t)).ToList();
            Border head = CreateCardContainer();
            head.Margin = new Thickness(0, 0, 0, 14);
            head.Padding = new Thickness(20, 16, 20, 16);
            headStack = new StackPanel();
            headStack.Children.Add(new TextBlock { Text = title, Foreground = TextPrimary, FontSize = 22, FontWeight = FontWeights.SemiBold });
            WrapPanel headActions = new WrapPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 8, 0, 0) };
            Action dot = () => headActions.Children.Add(new TextBlock { Text = "·", Foreground = TextSecondary, Margin = new Thickness(4, 0, 4, 0), VerticalAlignment = VerticalAlignment.Center });
            headActions.Children.Add(new TextBlock { Text = HardwareSummary(), Foreground = TextSecondary, FontSize = 12, VerticalAlignment = VerticalAlignment.Center });
            StackPanel reasons = null;
            if (hidden.Count > 0)
            {
                dot();
                string closedLabel = hidden.Count + (hidden.Count == 1 ? " opción no aplica" : " opciones no aplican") + " a tu equipo";
                Button whyHidden = CreateLinkButton(_tweakDevicePickerOpen ? "Ocultar motivos" : closedLabel);
                System.Windows.Automation.AutomationProperties.SetName(whyHidden, "Ver por qué hay opciones ocultas");
                reasons = new StackPanel { Margin = new Thickness(0, 10, 0, 0), ClipToBounds = true, Visibility = _tweakDevicePickerOpen ? Visibility.Visible : Visibility.Collapsed };
                foreach (var t in hidden)
                    reasons.Children.Add(new TextBlock { Text = "• " + TweakName(t) + ": " + UnmetRequirement(t), Foreground = TextSecondary, FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 1, 0, 1) });
                var panel = reasons;
                whyHidden.Click += (s, e) =>
                {
                    _tweakDevicePickerOpen = !_tweakDevicePickerOpen;
                    whyHidden.Content = _tweakDevicePickerOpen ? "Ocultar motivos" : closedLabel;
                    AnimateFold(panel, _tweakDevicePickerOpen);
                };
                headActions.Children.Add(whyHidden);
            }
            dot();
            Button recheckBtn = CreateLinkButton("↻ Revisar estados");
            recheckBtn.Click += async (s, e) => await RefreshTweaksStateNativeAsync();
            headActions.Children.Add(recheckBtn);
            int blackwallChanges = _tweaks.Count(IsTweakOn) + _changes.Count(c => IsOptimizationChange(c) && !_tweaks.Any(t => GetStr(t, "id") == GetStr(c, "id").Split('#')[0] && IsTweakOn(t)));
            if (blackwallChanges > 0)
            {
                dot();
                Button resetAllLink = CreateLinkButton("↩ Restablecer todo (" + blackwallChanges + ")");
                resetAllLink.ToolTip = "Deshace todos los ajustes de Blackwall de este equipo (WinUtil y Ceito, de cualquier versión). No toca tus preferencias.";
                resetAllLink.Click += async (s, e) => await RunUiActionAsync("tweaks-batch", resetAllLink, ResetEverythingAsync);
                headActions.Children.Add(resetAllLink);
            }
            headStack.Children.Add(headActions);
            if (reasons != null) headStack.Children.Add(reasons);
            if (showLeftovers)
            {
                _winutilLeftovers = new Border { Background = RiskHighBg, CornerRadius = new CornerRadius(8), Padding = new Thickness(12, 10, 12, 10), Margin = new Thickness(0, 12, 0, 0) };
                headStack.Children.Add(_winutilLeftovers);
                UpdateWinUtilLeftovers();
            }
            head.Child = headStack;
            return head;
        }

        private void UpdateWinUtilLeftovers()
        {
            if (_winutilLeftovers == null) return;
            var leftovers = _tweaks.Where(t => GetStr(t, "section") == "winutil" && IsActiveLeftover(t)).ToList();
            _winutilLeftovers.Visibility = leftovers.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            if (leftovers.Count == 0) _winutilLeftovers.Child = null;
            else
            {
                // Typically changes from an older version or another tool that this PC should not have.
                var banner = new DockPanel();
                Button revertLeftovers = CreateStyledButton("Revertir " + leftovers.Count + (leftovers.Count == 1 ? " ajuste" : " ajustes"), true);
                revertLeftovers.Margin = new Thickness(12, 0, 0, 0);
                revertLeftovers.Click += async (s, e) => await RunUiActionAsync("tweaks-batch", revertLeftovers, () => RevertLeftoversAsync(leftovers));
                DockPanel.SetDock(revertLeftovers, Dock.Right);
                banner.Children.Add(revertLeftovers);
                banner.Children.Add(new TextBlock { Text = "⚠ " + leftovers.Count + (leftovers.Count == 1 ? " ajuste aplicado no corresponde" : " ajustes aplicados no corresponden") + " a este equipo: " + string.Join(", ", leftovers.Select(TweakName)) + ".", Foreground = RiskHighText, FontSize = 12.5, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center });
                _winutilLeftovers.Child = banner;
            }
        }

        // Opens or closes a panel where it is: height and opacity glide, nothing else on the page moves or rebuilds.
        private void AnimateFold(FrameworkElement panel, bool open)
        {
            panel.BeginAnimation(FrameworkElement.HeightProperty, null);
            panel.BeginAnimation(UIElement.OpacityProperty, null);
            panel.Height = double.NaN;
            if (!MotionAllowed) { panel.Visibility = open ? Visibility.Visible : Visibility.Collapsed; return; }
            if (open)
            {
                panel.Visibility = Visibility.Visible;
                panel.Measure(new Size(Math.Max(200, ((FrameworkElement)panel.Parent).ActualWidth), double.PositiveInfinity));
                panel.BeginAnimation(FrameworkElement.HeightProperty, new DoubleAnimation(0, panel.DesiredSize.Height, TimeSpan.FromMilliseconds(240)) { EasingFunction = PageEase, FillBehavior = FillBehavior.Stop });
                panel.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(240)) { FillBehavior = FillBehavior.Stop });
            }
            else
            {
                var close = new DoubleAnimation(panel.ActualHeight, 0, TimeSpan.FromMilliseconds(200)) { EasingFunction = PageEase, FillBehavior = FillBehavior.Stop };
                close.Completed += (s, e) => { if (!_tweakDevicePickerOpen) panel.Visibility = Visibility.Collapsed; };
                panel.BeginAnimation(FrameworkElement.HeightProperty, close);
                panel.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(1, 0, TimeSpan.FromMilliseconds(200)) { FillBehavior = FillBehavior.Stop });
            }
        }

        private string TweakName(Dictionary<string, object> t)
        {
            return GetStr(t, "shortTitle").Length > 0 ? GetStr(t, "shortTitle") : GetStr(t, "title");
        }

        // One titled group of cards that the section search can filter (used by Ceito).
        private void AddTweakGroup(StackPanel target, List<Func<string, int>> filters, string title, string detail, Brush accent, List<Dictionary<string, object>> list)
        {
            if (list.Count == 0) return;
            var group = new StackPanel { Margin = new Thickness(0, 4, 0, 16) };
            var line = new DockPanel();
            var count = new TextBlock { Foreground = TextSecondary, FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center };
            DockPanel.SetDock(count, Dock.Right);
            line.Children.Add(count);
            var name = new StackPanel { Orientation = Orientation.Horizontal };
            name.Children.Add(new Border { Width = 4, Height = 18, CornerRadius = new CornerRadius(2), Background = accent, Margin = new Thickness(0, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center });
            name.Children.Add(new TextBlock { Text = title, Foreground = CyberCyanBrush, FontWeight = FontWeights.Bold, FontSize = 15.5, VerticalAlignment = VerticalAlignment.Center });
            name.Children.Add(new TextBlock { Text = "  " + detail, Foreground = TextSecondary, FontSize = 12, VerticalAlignment = VerticalAlignment.Center });
            line.Children.Add(name);
            group.Children.Add(new Border { BorderBrush = BorderSubtle, BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(0, 4, 0, 10), Margin = new Thickness(0, 0, 0, 12), Child = line });
            var grid = new AdaptiveCardGrid { Columns = 2, MaxColumns = 2 };
            var filter = CreateCardFilter(grid, list, BuildTweakCard, "title", "shortTitle", "description");
            group.Children.Add(grid);
            target.Children.Add(group);
            filters.Add(q => { int c = filter(q); group.Visibility = c == 0 ? Visibility.Collapsed : Visibility.Visible; count.Text = c.ToString(); return c; });
        }

        private void AddSearchableGroups(StackPanel root, StackPanel searchHost, Action<StackPanel, List<Func<string, int>>> fill)
        {
            var filters = new List<Func<string, int>>();
            var groups = new StackPanel();
            fill(groups, filters);
            var empty = CreateBanner("Sin resultados", "Prueba con otro texto.");
            groups.Children.Add(empty);
            Action<string> applyFilter = query => { int c = 0; foreach (var filter in filters) c += filter(query); empty.Visibility = c == 0 && _hardware != null ? Visibility.Visible : Visibility.Collapsed; };
            var search = (FrameworkElement)CreateSectionSearch(_tweakSearchText, value => { _tweakSearchText = value; applyFilter(value); });
            search.Margin = new Thickness(0, 8, 0, 0);
            searchHost.Children.Add(search);
            applyFilter(_tweakSearchText);
            root.Children.Add(groups);
        }

        private static readonly SolidColorBrush WinUtilRowHoverBrush = CreateFrozenAlphaBrush(14, 255, 255, 255);
        private static readonly SolidColorBrush WinUtilRowSelectedBrush = CreateFrozenAlphaBrush(30, 143, 24, 40);
        private static SolidColorBrush CreateFrozenAlphaBrush(byte a, byte r, byte g, byte b)
        {
            var brush = new SolidColorBrush(Color.FromArgb(a, r, g, b));
            brush.Freeze();
            return brush;
        }

        // Compact Chris Titus-style checklist card for WinUtil's 3-column layout.
        private void AddWinUtilChecklistGroup(StackPanel target, List<Func<string, int>> filters, string title, string detail, Brush accent, List<Dictionary<string, object>> list)
        {
            if (list.Count == 0) return;
            Border card = CreateCardContainer();
            card.Uid = "winutil-group-card";
            card.Padding = new Thickness(14, 12, 14, 12);
            card.Margin = new Thickness(0, 0, 0, 12);
            var body = new StackPanel();

            var hdr = new DockPanel();
            var count = new TextBlock { Foreground = TextSecondary, FontSize = 11, VerticalAlignment = VerticalAlignment.Center };
            DockPanel.SetDock(count, Dock.Right);
            hdr.Children.Add(count);
            var nameStack = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            nameStack.Children.Add(new System.Windows.Shapes.Ellipse { Width = 8, Height = 8, Fill = accent, Margin = new Thickness(0, 0, 7, 0), VerticalAlignment = VerticalAlignment.Center });
            nameStack.Children.Add(new TextBlock { Text = title, Foreground = TextPrimary, FontWeight = FontWeights.Bold, FontSize = 13.5, VerticalAlignment = VerticalAlignment.Center });
            if (!string.IsNullOrWhiteSpace(detail))
                nameStack.Children.Add(new TextBlock { Text = " · " + detail, Foreground = TextSecondary, FontSize = 11, VerticalAlignment = VerticalAlignment.Center });
            hdr.Children.Add(nameStack);
            body.Children.Add(new Border { BorderBrush = BorderSubtle, BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(0, 0, 0, 7), Margin = new Thickness(0, 0, 0, 6), Child = hdr });

            var rowsPanel = new StackPanel();
            var entries = new List<KeyValuePair<UIElement, string>>();
            foreach (var t in list)
            {
                UIElement row = BuildWinUtilRow(t);
                if (_pageCardBudget-- > 0) rowsPanel.Children.Add(row);
                else _deferredCards.Enqueue(new KeyValuePair<Panel, UIElement>(rowsPanel, row));
                string searchable = string.Join(" ", new[] { GetStr(t, "title"), GetStr(t, "shortTitle"), GetStr(t, "description"), GetStr(t, "summary") });
                entries.Add(new KeyValuePair<UIElement, string>(row, searchable));
            }
            body.Children.Add(rowsPanel);
            card.Child = body;
            target.Children.Add(card);

            filters.Add(q =>
            {
                int visible = FilterWinUtilRows(entries, q);
                card.Visibility = visible == 0 ? Visibility.Collapsed : Visibility.Visible;
                count.Text = visible.ToString();
                return visible;
            });
        }

        private static int FilterWinUtilRows(IEnumerable<KeyValuePair<UIElement, string>> entries, string query)
        {
            int visible = 0;
            foreach (var entry in entries)
            {
                bool show = string.IsNullOrEmpty(query) || entry.Value.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0;
                entry.Key.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
                if (show) visible++;
            }
            return visible;
        }

        private UIElement BuildWinUtilRow(Dictionary<string, object> t)
        {
            string id = GetStr(t, "id");
            string shortTitle = TweakName(t);
            string fullTitle = GetStr(t, "title");
            string desc = GetStr(t, "description");
            if (string.IsNullOrWhiteSpace(desc)) desc = GetStr(t, "summary");
            string warning = TweakWarning(t);
            bool frozen = IsFrozen(t);
            bool isApplied = _tweakStates.ContainsKey(id) && _tweakStates[id];
            bool isPartial = _tweakPartial.Contains(id);
            bool isMarked = _profileSelection.Contains(id);

            Border row = new Border
            {
                Uid = "motion-card",
                Tag = id,
                CornerRadius = new CornerRadius(8),
                BorderThickness = new Thickness(1),
                BorderBrush = Brushes.Transparent,
                Background = isMarked ? WinUtilRowSelectedBrush : Brushes.Transparent,
                Padding = new Thickness(6, 5, 6, 5),
                Margin = new Thickness(0, 1, 0, 1),
                Cursor = Cursors.Hand
            };

            // Lazy hover description (built on first 1.2s hover to avoid allocating ~100 tooltip nodes on tab open).
            row.ToolTip = fullTitle;
            ToolTipService.SetInitialShowDelay(row, 1200);
            ToolTipService.SetShowDuration(row, 15000);
            ToolTipService.SetBetweenShowDelay(row, 400);
            bool tipBuilt = false;
            row.ToolTipOpening += (s, e) =>
            {
                if (tipBuilt) return;
                tipBuilt = true;
                StackPanel tipPanel = new StackPanel { MaxWidth = 336 };
                tipPanel.Children.Add(new TextBlock { Text = fullTitle, FontWeight = FontWeights.SemiBold, FontSize = 12.5, TextWrapping = TextWrapping.Wrap });
                if (!string.IsNullOrWhiteSpace(desc))
                    tipPanel.Children.Add(new TextBlock { Text = desc, Foreground = TextSecondary, FontSize = 11.5, Margin = new Thickness(0, 4, 0, 0), TextWrapping = TextWrapping.Wrap });
                if (!string.IsNullOrWhiteSpace(warning))
                    tipPanel.Children.Add(new TextBlock { Text = "▲ " + warning, Foreground = RiskMedText, FontSize = 11, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 6, 0, 0), TextWrapping = TextWrapping.Wrap });
                row.ToolTip = tipPanel;
            };

            DockPanel dock = new DockPanel();

            CheckBox selectChk = new CheckBox
            {
                IsChecked = isMarked,
                IsEnabled = !frozen && (_sessionAccount == null || !TouchesUserHive(t)),
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 8, 0),
                Cursor = Cursors.Hand
            };
            System.Windows.Automation.AutomationProperties.SetName(selectChk, "Seleccionar " + shortTitle);
            _winutilCheckboxes[id] = selectChk;
            DockPanel.SetDock(selectChk, Dock.Left);
            dock.Children.Add(selectChk);

            TextBlock badgeText = new TextBlock
            {
                FontSize = 9.5,
                FontWeight = FontWeights.Bold
            };
            Border statusPill = new Border
            {
                CornerRadius = new CornerRadius(5),
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(6, 1, 6, 1),
                Margin = new Thickness(6, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = badgeText
            };
            DockPanel.SetDock(statusPill, Dock.Right);
            dock.Children.Add(statusPill);

            TextBlock label = new TextBlock
            {
                Text = shortTitle,
                Foreground = TextPrimary,
                FontSize = 12,
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            dock.Children.Add(label);
            row.Child = dock;

            Action<bool> updateRowUi = appliedNow =>
            {
                bool partialNow = _tweakPartial.Contains(id);
                bool markedNow = _profileSelection.Contains(id);
                selectChk.IsChecked = markedNow;
                row.Background = markedNow ? WinUtilRowSelectedBrush : Brushes.Transparent;
                row.BorderBrush = markedNow ? AccentBrush : Brushes.Transparent;
                if (appliedNow && !partialNow)
                {
                    statusPill.Visibility = Visibility.Visible;
                    statusPill.Background = RiskLowBg;
                    statusPill.BorderBrush = RiskLowText;
                    badgeText.Foreground = RiskLowText;
                    badgeText.Text = "Activo";
                }
                else if (partialNow)
                {
                    statusPill.Visibility = Visibility.Visible;
                    statusPill.Background = RiskMedBg;
                    statusPill.BorderBrush = RiskMedText;
                    badgeText.Foreground = RiskMedText;
                    badgeText.Text = "En parte";
                }
                else if (markedNow)
                {
                    statusPill.Visibility = Visibility.Visible;
                    statusPill.Background = RiskHighBg;
                    statusPill.BorderBrush = CyberCyanBrush;
                    badgeText.Foreground = CyberCyanBrush;
                    badgeText.Text = "Se aplicará";
                }
                else
                {
                    statusPill.Visibility = Visibility.Collapsed;
                }
            };
            _tweakCardUpdaters[id] = updateRowUi;
            updateRowUi(isApplied);

            selectChk.Click += (s, e) =>
            {
                _profileSelectionName = null;
                if (selectChk.IsChecked == true) _profileSelection.Add(id);
                else _profileSelection.Remove(id);
                bool nowApplied = _tweakStates.ContainsKey(id) && _tweakStates[id];
                updateRowUi(nowApplied);
                UpdateWinUtilActionBar();
            };

            row.MouseEnter += (s, e) =>
            {
                if (_profileSelection.Contains(id)) return;
                row.Background = WinUtilRowHoverBrush;
                row.SetResourceReference(Border.BorderBrushProperty, "MaterialEdge");
            };
            row.MouseLeave += (s, e) =>
            {
                if (_profileSelection.Contains(id)) return;
                row.Background = Brushes.Transparent;
                row.BorderBrush = Brushes.Transparent;
            };
            label.MouseLeftButtonUp += (s, e) =>
            {
                if (!selectChk.IsEnabled) return;
                selectChk.IsChecked = selectChk.IsChecked != true;
                selectChk.RaiseEvent(new RoutedEventArgs(CheckBox.ClickEvent));
            };

            return row;
        }

        private UIElement BuildWinUtilView()
        {
            var root = new StackPanel();
            var section = _tweaks.Where(t => GetStr(t, "section") == "winutil").ToList();
            StackPanel headStack;
            root.Children.Add(BuildTweaksHeader("WinUtil", section, true, out headStack));
            if (_sessionAccount != null)
                headStack.Children.Add(new Border { BorderBrush = RiskHighText, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10), Padding = new Thickness(12, 10, 12, 10), Margin = new Thickness(0, 12, 0, 0),
                    Child = new TextBlock { Text = "Blackwall se abrió con la cuenta " + WindowsIdentity.GetCurrent().Name + ", pero la sesión es de " + _sessionAccount + ". Los ajustes de usuario y las preferencias se aplicarían a esa otra cuenta, así que están bloqueados; los ajustes de todo el equipo sí funcionan. Para cambiar los tuyos, haz administrador a tu cuenta y abre Blackwall desde ella.", Foreground = TextPrimary, FontSize = 12.5, TextWrapping = TextWrapping.Wrap } });

            var profiles = new WrapPanel { Margin = new Thickness(0, 10, 0, 0) };
            profiles.Children.Add(new TextBlock { Text = "Selecciones recomendadas", Foreground = TextSecondary, FontSize = 12, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 4) });
            foreach (string profileName in WinUtilProfiles.Keys)
            {
                string name = profileName;
                Button profile = CreateStyledButton(name, _profileSelectionName == name);
                profile.Margin = new Thickness(0, 0, 6, 4);
                profile.Padding = new Thickness(12, 5, 12, 5);
                profile.ToolTip = ProfileHints[name];
                profile.Click += (s, e) => SelectProfile(name);
                _winutilProfileButtons[name] = profile;
                profiles.Children.Add(profile);
            }

            Button clearBtn = CreateStyledButton("Limpiar", false);
            clearBtn.Margin = new Thickness(6, 0, 6, 4);
            clearBtn.Padding = new Thickness(10, 5, 10, 5);
            clearBtn.ToolTip = "Desmarcar todos los ajustes seleccionados";
            clearBtn.Click += (s, e) => ClearWinUtilSelection();
            profiles.Children.Add(clearBtn);

            Button selectActiveBtn = CreateStyledButton("Seleccionar activos", false);
            selectActiveBtn.Margin = new Thickness(0, 0, 6, 4);
            selectActiveBtn.Padding = new Thickness(10, 5, 10, 5);
            selectActiveBtn.ToolTip = "Marcar todos los ajustes de WinUtil que están aplicados actualmente en el equipo";
            selectActiveBtn.Click += (s, e) => SelectActiveWinUtilTweaks();
            profiles.Children.Add(selectActiveBtn);

            Button appxBtn = CreateStyledButton("Apps preinstaladas (AppX)", _profileSelection.Contains("winutil_remove_microsoft_apps"));
            appxBtn.IsEnabled = _sessionAccount == null;
            appxBtn.Margin = new Thickness(0, 0, 0, 4);
            appxBtn.Padding = new Thickness(10, 5, 10, 5);
            appxBtn.ToolTip = "Incluir o quitar de la selección la eliminación segura de apps preinstaladas de Microsoft";
            appxBtn.Click += (s, e) => ToggleAppXRemovalSelection();
            _winutilAppxBtn = appxBtn;
            profiles.Children.Add(appxBtn);

            headStack.Children.Add(profiles);

            var actionBar = new DockPanel();
            _winutilApplySelectedBtn = CreateStyledButton("Aplicar seleccionados (0)", true);
            _winutilApplySelectedBtn.Margin = new Thickness(8, 0, 0, 0);
            _winutilApplySelectedBtn.Click += async (s, e) => await RunUiActionAsync("tweaks-batch", _winutilApplySelectedBtn, ApplySelectedTweaksAsync);
            DockPanel.SetDock(_winutilApplySelectedBtn, Dock.Right);
            actionBar.Children.Add(_winutilApplySelectedBtn);

            _winutilRevertSelectedBtn = CreateStyledButton("Revertir seleccionados (0)", false);
            _winutilRevertSelectedBtn.Margin = new Thickness(8, 0, 0, 0);
            _winutilRevertSelectedBtn.Click += async (s, e) => await RunUiActionAsync("tweaks-batch", _winutilRevertSelectedBtn, RevertSelectedTweaksAsync);
            DockPanel.SetDock(_winutilRevertSelectedBtn, Dock.Right);
            actionBar.Children.Add(_winutilRevertSelectedBtn);

            _winutilSelectionSummary = new TextBlock { Foreground = TextPrimary, FontSize = 12.2, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center };
            actionBar.Children.Add(_winutilSelectionSummary);
            UpdateWinUtilActionBar();

            var actionFrame = new Border
            {
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(14),
                Padding = new Thickness(14, 8, 14, 8),
                Margin = new Thickness(0, 10, 0, 0),
                Child = actionBar
            };
            actionFrame.SetResourceReference(Border.BackgroundProperty, "MaterialButtonSurface");
            actionFrame.SetResourceReference(Border.BorderBrushProperty, "MaterialEdge");
            headStack.Children.Add(actionFrame);

            Func<string, List<Dictionary<string, object>>> inGroup = g => section.Where(t => GetStr(t, "group") == g && (TweakAvailable(t) || IsTweakOn(t))).ToList();
            var filters = new List<Func<string, int>>();
            var columnsGrid = new Grid();
            columnsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.0, GridUnitType.Star) });
            columnsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            columnsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.0, GridUnitType.Star) });
            columnsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            columnsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.05, GridUnitType.Star) });

            var leftCol = new StackPanel();
            AddWinUtilChecklistGroup(leftCol, filters, "Esenciales", "Essential Tweaks", RiskLowText, inGroup("esenciales"));
            Grid.SetColumn(leftCol, 0);
            columnsGrid.Children.Add(leftCol);

            var midCol = new StackPanel();
            AddWinUtilChecklistGroup(midCol, filters, "Avanzados", "precaución", RiskMedText, inGroup("avanzados"));
            AddWinUtilChecklistGroup(midCol, filters, "Planes de energía", "PC de escritorio", CyberCyanBrush, inGroup("energia"));
            Grid.SetColumn(midCol, 2);
            columnsGrid.Children.Add(midCol);

            var rightCol = new StackPanel();
            Func<string, int> filterPreferences;
            rightCol.Children.Add(BuildFilterablePreferences(section.Where(t => IsPreference(t) && TweakAvailable(t)).ToList(), out filterPreferences));
            filters.Add(filterPreferences);
            rightCol.Children.Add(BuildCleanupCard());
            Grid.SetColumn(rightCol, 4);
            columnsGrid.Children.Add(rightCol);

            var empty = CreateBanner("Sin resultados", "Prueba con otro texto.");
            var bodyPanel = new StackPanel();
            bodyPanel.Children.Add(empty);
            bodyPanel.Children.Add(columnsGrid);

            Action<string> applyFilter = query =>
            {
                int c = 0;
                foreach (var filter in filters) c += filter(query);
                empty.Visibility = c == 0 && _hardware != null ? Visibility.Visible : Visibility.Collapsed;
            };
            var search = (FrameworkElement)CreateSectionSearch(_tweakSearchText, value => { _tweakSearchText = value; applyFilter(value); });
            search.Margin = new Thickness(0, 10, 0, 0);
            headStack.Children.Add(search);
            applyFilter(_tweakSearchText);

            root.Children.Add(bodyPanel);
            return root;
        }

        // ── Preferencias: interruptores que se acumulan y se aplican juntos con un botón.
        // applyMode says when Windows shows each one: "instant" (Blackwall tells Windows right away), "explorer"
        // (Blackwall restarts Explorer after applying) or "restart" (only after restarting the PC).
        private readonly Dictionary<string, bool> _pendingPreferences = new Dictionary<string, bool>();
        private bool _restartScheduled;
        private Action _syncWinUtilPreferences;

        private static readonly string[][] PreferenceGroups =
        {
            new[] { "instant", "Al instante", "Blackwall avisa a Windows en cuanto se aplican, como hace Configuración." },
            new[] { "explorer", "Al reiniciar el Explorador", "Blackwall reinicia el Explorador al aplicarlas: la barra de tareas parpadea un segundo y se cierran las carpetas abiertas (tus programas no)." },
            new[] { "restart", "Al reiniciar el equipo", "Windows las lee al arrancar. Usa «Aplicar y reiniciar ahora»." }
        };

        private static readonly SolidColorBrush SwitchOnTrackDark = CreateFrozenBrush(17, 56, 43);
        private static readonly SolidColorBrush SwitchOnTrackLight = CreateFrozenBrush(22, 104, 72);

        private Button CreateSwitch(bool on, bool enabled, string name)
        {
            var knob = new System.Windows.Shapes.Ellipse { Width = 14, Height = 14, Fill = on ? Brushes.White : TextSecondary, HorizontalAlignment = on ? HorizontalAlignment.Right : HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(3, 0, 3, 0) };
            var track = new Border { Width = 38, Height = 20, CornerRadius = new CornerRadius(10), BorderThickness = new Thickness(1), Child = knob };
            ApplySwitchVisual(track, knob, on);
            var button = new Button { Content = track, Background = Brushes.Transparent, BorderThickness = new Thickness(0), Padding = new Thickness(0), MinHeight = 0, Cursor = Cursors.Hand, IsEnabled = enabled, VerticalAlignment = VerticalAlignment.Center, Opacity = enabled ? 1 : 0.5 };
            button.SetResourceReference(FrameworkElement.StyleProperty, "FlatButton");
            System.Windows.Automation.AutomationProperties.SetName(button, name + (on ? ": activado" : ": desactivado"));
            return button;
        }

        private void ApplySwitchVisual(Border track, System.Windows.Shapes.Ellipse knob, bool on)
        {
            knob.Fill = on ? Brushes.White : TextSecondary;
            knob.HorizontalAlignment = on ? HorizontalAlignment.Right : HorizontalAlignment.Left;
            if (on)
            {
                track.SetResourceReference(Border.BackgroundProperty, "SwitchOnTrack");
                track.SetResourceReference(Border.BorderBrushProperty, "SwitchOnEdge");
            }
            else
            {
                track.SetResourceReference(Border.BackgroundProperty, "MaterialButtonSurface");
                track.SetResourceReference(Border.BorderBrushProperty, "MaterialEdge");
            }
        }

        private UIElement BuildPreferencesCard(List<Dictionary<string, object>> prefs)
        {
            Func<string, int> unused;
            return BuildFilterablePreferences(prefs, out unused);
        }

        private UIElement BuildFilterablePreferences(List<Dictionary<string, object>> prefs, out Func<string, int> filter)
        {
            Border card = CreateCardContainer();
            card.Padding = new Thickness(14, 12, 14, 12);
            card.Margin = new Thickness(0, 0, 0, 12);
            var stack = new StackPanel();
            var hdr = new DockPanel();
            var cnt = new TextBlock { Text = prefs.Count.ToString(), Foreground = TextSecondary, FontSize = 11, VerticalAlignment = VerticalAlignment.Center };
            DockPanel.SetDock(cnt, Dock.Right);
            hdr.Children.Add(cnt);
            var nameStack = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            nameStack.Children.Add(new System.Windows.Shapes.Ellipse { Width = 8, Height = 8, Fill = TextSecondary, Margin = new Thickness(0, 0, 7, 0), VerticalAlignment = VerticalAlignment.Center });
            nameStack.Children.Add(new TextBlock { Text = "Preferencias", Foreground = TextPrimary, FontWeight = FontWeights.Bold, FontSize = 13.5, VerticalAlignment = VerticalAlignment.Center });
            nameStack.Children.Add(new TextBlock { Text = " · Windows", Foreground = TextSecondary, FontSize = 11, VerticalAlignment = VerticalAlignment.Center });
            hdr.Children.Add(nameStack);
            stack.Children.Add(new Border { BorderBrush = BorderSubtle, BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(0, 0, 0, 7), Margin = new Thickness(0, 0, 0, 4), Child = hdr });

            bool known = _hardware != null && _loadedModules.Contains("tweaks");
            if (prefs.Count == 0 && _hardware != null) stack.Children.Add(new TextBlock { Text = "No hay preferencias disponibles para este equipo.", Foreground = TextSecondary, FontSize = 12 });

            var actionHost = new StackPanel();
            var prefUpdaters = new List<Action>();
            Action rebuildPrefActions = null;
            rebuildPrefActions = () =>
            {
                actionHost.Children.Clear();
                if (_restartScheduled)
                {
                    var bar = new DockPanel { Margin = new Thickness(0, 10, 0, 0) };
                    Button cancel = CreateStyledButton("Cancelar el reinicio", true);
                    cancel.Margin = new Thickness(8, 0, 0, 0);
                    cancel.Click += (s, e) => CancelRestart();
                    DockPanel.SetDock(cancel, Dock.Right);
                    bar.Children.Add(cancel);
                    bar.Children.Add(new TextBlock { Text = "El equipo se reiniciará en unos segundos para aplicar las preferencias. Guarda tu trabajo.", Foreground = RiskMedText, FontSize = 12, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap });
                    actionHost.Children.Add(bar);
                }
                else if (_pendingPreferences.Count > 0)
                {
                    bool needsRestart = _pendingPreferences.Keys.Any(id => prefs.Any(p => GetStr(p, "id") == id && GetStr(p, "applyMode") == "restart"));
                    var bar = new WrapPanel { Margin = new Thickness(0, 10, 0, 0) };
                    Button apply = CreateStyledButton(needsRestart ? "Aplicar y reiniciar ahora" : "Aplicar preferencias (" + _pendingPreferences.Count + ")", true);
                    apply.Padding = new Thickness(12, 6, 12, 6);
                    apply.Margin = new Thickness(0, 0, 6, 4);
                    apply.Click += async (s, e) => await RunUiActionAsync("tweaks-batch", apply, () => ApplyPendingPreferencesAsync(needsRestart));
                    bar.Children.Add(apply);
                    if (needsRestart)
                    {
                        Button later = CreateStyledButton("Aplicar sin reiniciar", false);
                        later.Padding = new Thickness(10, 6, 10, 6);
                        later.Margin = new Thickness(0, 0, 6, 4);
                        later.Click += async (s, e) => await RunUiActionAsync("tweaks-batch", later, () => ApplyPendingPreferencesAsync(false));
                        bar.Children.Add(later);
                    }
                    Button discard = CreateStyledButton("Descartar", false);
                    discard.Padding = new Thickness(10, 6, 10, 6);
                    discard.Margin = new Thickness(0, 0, 0, 4);
                    discard.Click += (s, e) =>
                    {
                        _pendingPreferences.Clear();
                        foreach (var u in prefUpdaters) u();
                        rebuildPrefActions();
                    };
                    bar.Children.Add(discard);
                    actionHost.Children.Add(bar);
                }
            };

            var groups = new List<Func<string, int>>();
            foreach (var group in PreferenceGroups)
            {
                var inGroup = prefs.Where(p => GetStr(p, "applyMode") == group[0]).ToList();
                if (inGroup.Count == 0) continue;
                var grpLabel = new TextBlock { Text = group[1].ToUpperInvariant(), Foreground = TextSecondary, FontWeight = FontWeights.Bold, FontSize = 10, Margin = new Thickness(4, 8, 0, 3), ToolTip = group[2] };
                ToolTipService.SetInitialShowDelay(grpLabel, 1000);
                stack.Children.Add(grpLabel);
                var listPanel = new StackPanel();
                var entries = new Dictionary<UIElement, string>();
                foreach (var p in inGroup)
                {
                    var pref = p;
                    string id = GetStr(pref, "id");
                    string pTitle = GetStr(pref, "title");
                    string pSummary = GetStr(pref, "summary");
                    bool current = _tweakStates.ContainsKey(id) && _tweakStates[id];
                    bool pending = _pendingPreferences.ContainsKey(id);
                    bool shown = pending ? _pendingPreferences[id] : current;
                    var row = new DockPanel { Margin = new Thickness(4, 3, 2, 3), Tag = id };
                    if (!string.IsNullOrWhiteSpace(pSummary))
                    {
                        row.ToolTip = pTitle;
                        ToolTipService.SetInitialShowDelay(row, 1200);
                        ToolTipService.SetShowDuration(row, 15000);
                        bool tipBuilt = false;
                        row.ToolTipOpening += (s, e) =>
                        {
                            if (tipBuilt) return;
                            tipBuilt = true;
                            var tip = new StackPanel { MaxWidth = 320 };
                            tip.Children.Add(new TextBlock { Text = pTitle, FontWeight = FontWeights.SemiBold, FontSize = 12, TextWrapping = TextWrapping.Wrap });
                            tip.Children.Add(new TextBlock { Text = pSummary, Foreground = TextSecondary, FontSize = 11.5, Margin = new Thickness(0, 4, 0, 0), TextWrapping = TextWrapping.Wrap });
                            row.ToolTip = tip;
                        };
                    }
                    Button toggle = CreateSwitch(shown, known && !_restartScheduled && (_sessionAccount == null || !TouchesUserHive(pref)), pTitle);
                    toggle.Margin = new Thickness(8, 0, 0, 0);
                    DockPanel.SetDock(toggle, Dock.Right);
                    row.Children.Add(toggle);
                    var titleText = new TextBlock
                    {
                        Text = pTitle + (pending ? " ●" : ""),
                        Foreground = pending ? CyberCyanBrush : TextPrimary,
                        FontWeight = pending ? FontWeights.SemiBold : FontWeights.Normal,
                        FontSize = 12,
                        VerticalAlignment = VerticalAlignment.Center,
                        TextTrimming = TextTrimming.CharacterEllipsis
                    };
                    row.Children.Add(titleText);

                    Action syncRow = () =>
                    {
                        bool nowCur = _tweakStates.ContainsKey(id) && _tweakStates[id];
                        bool nowPend = _pendingPreferences.ContainsKey(id);
                        bool nowShown = nowPend ? _pendingPreferences[id] : nowCur;
                        var trk = toggle.Content as Border;
                        var knb = trk == null ? null : trk.Child as System.Windows.Shapes.Ellipse;
                        if (trk != null && knb != null) ApplySwitchVisual(trk, knb, nowShown);
                        System.Windows.Automation.AutomationProperties.SetName(toggle, pTitle + (nowShown ? ": activado" : ": desactivado"));
                        titleText.Text = pTitle + (nowPend ? " ●" : "");
                        titleText.Foreground = nowPend ? CyberCyanBrush : TextPrimary;
                        titleText.FontWeight = nowPend ? FontWeights.SemiBold : FontWeights.Normal;
                    };
                    prefUpdaters.Add(syncRow);

                    toggle.Click += (s, e) =>
                    {
                        bool nowCur = _tweakStates.ContainsKey(id) && _tweakStates[id];
                        bool nowShown = _pendingPreferences.ContainsKey(id) ? _pendingPreferences[id] : nowCur;
                        bool wanted = !nowShown;
                        if (wanted == nowCur) _pendingPreferences.Remove(id); else _pendingPreferences[id] = wanted;
                        syncRow();
                        rebuildPrefActions();
                    };
                    listPanel.Children.Add(row);
                    entries.Add(row, pTitle + " " + pSummary + " " + GetStr(pref, "description"));
                }
                stack.Children.Add(listPanel);
                groups.Add(query =>
                {
                    int count = FilterWinUtilRows(entries, query);
                    grpLabel.Visibility = count > 0 ? Visibility.Visible : Visibility.Collapsed;
                    return count;
                });
            }
            _syncWinUtilPreferences = () =>
            {
                foreach (var update in prefUpdaters) update();
                rebuildPrefActions();
            };
            rebuildPrefActions();
            stack.Children.Add(actionHost);
            card.Child = stack;
            filter = query =>
            {
                int count = groups.Sum(group => group(query ?? ""));
                cnt.Text = count.ToString();
                card.Visibility = _restartScheduled || count > 0 || string.IsNullOrEmpty(query) ? Visibility.Visible : Visibility.Collapsed;
                return count;
            };
            return card;
        }

        // Each preference runs as its own journaled change (id#on / id#off) with the exact earlier values saved.
        internal Task SetPreferenceAsync(Dictionary<string, object> pref, bool on)
        {
            string title = GetStr(pref, "title") + (on ? ": activar" : ": desactivar");
            var change = new Dictionary<string, object> { { "id", GetStr(pref, "id") + (on ? "#on" : "#off") }, { "title", title }, { "shortTitle", title }, { "preference", true }, { "applyOps", pref[on ? "applyOps" : "undoOps"] } };
            foreach (string key in new[] { "requires", "osCompatibility", "deviceScope" }) if (pref.ContainsKey(key)) change[key] = pref[key];
            return _executeTweakAction(change, true);
        }

        // Makes an "instant" preference visible now, from the values just written to the registry.
        private void NotifyPreference(string id)
        {
            Func<string, string, int> read = (key, name) => { int v; int.TryParse(Convert.ToString(Registry.GetValue(@"HKEY_CURRENT_USER\" + key, name, "0")), out v); return v; };
            switch (id)
            {
                case "pref_dark_mode": SettingsNotify.Broadcast("ImmersiveColorSet"); break; // what Settings sends; not documented by Microsoft
                case "pref_mouse_accel": SettingsNotify.Mouse(read(@"Control Panel\Mouse", "MouseThreshold1"), read(@"Control Panel\Mouse", "MouseThreshold2"), read(@"Control Panel\Mouse", "MouseSpeed")); break;
                case "pref_window_snapping": SettingsNotify.WindowArranging(read(@"Control Panel\Desktop", "WindowArrangementActive") == 1); break;
                case "pref_sticky_keys": SettingsNotify.AccessibilityFlags((uint)read(@"Control Panel\Accessibility\StickyKeys", "Flags"), (uint)read(@"Control Panel\Accessibility\ToggleKeys", "Flags"), (uint)read(@"Control Panel\Accessibility\Keyboard Response", "Flags")); break;
            }
        }

        // Applies, re-reads every value and only then restarts Explorer or (if asked and everything checked out) the PC.
        internal async Task ApplyPendingPreferencesAsync(bool restartAfter)
        {
            if (_pendingPreferences.Count == 0) return;
            if (!TryBeginSystemChange("Preferencias (" + _pendingPreferences.Count + ")" + (restartAfter ? " y reinicio" : ""))) return;
            var problems = new List<string>();
            bool explorer = false;
            try
            {
                if (!await EnsureRestorePointAsync()) return;
                var activity = BeginOperation("Aplicar preferencias", "Optimización", _pendingPreferences.Count + 1);
                var applied = new List<KeyValuePair<Dictionary<string, object>, bool>>();
                foreach (var pair in _pendingPreferences.ToList())
                {
                    var pref = _tweaks.FirstOrDefault(t => GetStr(t, "id") == pair.Key);
                    if (pref == null) { _pendingPreferences.Remove(pair.Key); continue; }
                    StepOperation(activity, GetStr(pref, "title") + (pair.Value ? ": activar" : ": desactivar"), true, false);
                    try
                    {
                        await SetPreferenceAsync(pref, pair.Value);
                        _pendingPreferences.Remove(pair.Key);
                        applied.Add(new KeyValuePair<Dictionary<string, object>, bool>(pref, pair.Value));
                        if (GetStr(pref, "applyMode") == "instant")
                            try { _notifyPreference(pair.Key); } catch (Exception ex) { AppendLog(GetStr(pref, "title") + ": se guardó, pero Windows no lo aplicó al instante (" + ex.Message + "); se verá al cerrar sesión", "warn", "Optimización"); }
                        if (GetStr(pref, "applyMode") == "explorer") explorer = true;
                    }
                    catch (Exception ex) { problems.Add(GetStr(pref, "title") + ": " + ex.Message); AppendLog(GetStr(pref, "title") + ": " + ex.Message, "ERROR"); }
                }
                StepOperation(activity, "Comprobando cada preferencia en el registro", true, false);
                await RefreshTweaksAfterChangeAsync();
                foreach (var pair in applied)
                {
                    bool now = _tweakStates.ContainsKey(GetStr(pair.Key, "id")) && _tweakStates[GetStr(pair.Key, "id")];
                    if (now != pair.Value) problems.Add(GetStr(pair.Key, "title") + ": Windows no conservó el cambio");
                }
                CompleteOperation(activity, problems.Count == 0, problems.Count == 0 ? "Preferencias aplicadas y comprobadas" : "Con problemas: " + string.Join("; ", problems));
            }
            finally { EndSystemChange(); }
            if (explorer && problems.Count == 0) await _restartExplorer();
            if (restartAfter && problems.Count == 0)
            {
                if (_confirmRestart() && _runShutdown("/r /t 20 /c \"Blackwall reinicia el equipo para aplicar las preferencias. Guarda tu trabajo.\""))
                {
                    _restartScheduled = true;
                    SetStatus("● Preferencias comprobadas: el equipo se reinicia en 20 segundos", "Guarda tu trabajo");
                }
                else SetStatus("● Preferencias aplicadas y comprobadas", "Se verán al reiniciar el equipo");
            }
            else if (problems.Count > 0) SetStatus("✕ " + problems.Count + " preferencias no se aplicaron; no se reinicia", string.Join("; ", problems));
            else SetStatus("● Preferencias aplicadas y comprobadas", "Listo");
            if (_restartScheduled || CurrentModuleKey() != "tweaks") RenderCurrentTab();
        }

        private bool ConfirmRestart()
        {
            StackPanel body;
            WrapPanel actions;
            Window dialog = CreateAppDialog("Reiniciar el equipo", 500, out body, out actions);
            body.Children.Add(DialogText("Las preferencias ya están aplicadas y comprobadas. Para verlas, Windows tiene que reiniciarse.", TextPrimary, 12.5));
            body.Children.Add(DialogText("El equipo se reiniciará en 20 segundos. Guarda tu trabajo antes. Podrás cancelarlo desde Blackwall.", TextSecondary, 12));
            bool confirmed = false;
            AddDialogButton(actions, "Reiniciar más tarde", false).Click += (s, e) => dialog.Close();
            AddDialogButton(actions, "Reiniciar ahora", true).Click += (s, e) => { confirmed = true; dialog.Close(); };
            ShowAppDialog(dialog);
            return confirmed;
        }

        private void CancelRestart()
        {
            _restartScheduled = !_runShutdown("/a") && _restartScheduled;
            SetStatus(_restartScheduled ? "✕ No se pudo cancelar el reinicio" : "● Reinicio cancelado", "Las preferencias se verán al reiniciar el equipo");
            RenderCurrentTab();
        }

        // Windows restarts its shell by itself (non-elevated) after explorer.exe ends; Blackwall never starts an
        // elevated Explorer of its own.
        private async Task RestartExplorerAsync()
        {
            int session;
            using (var current = Process.GetCurrentProcess()) session = current.SessionId;
            await Task.Run(() => { int code; RunSystemToolDirect("taskkill.exe", "/f /fi \"SESSION eq " + session + "\" /im explorer.exe", out code, 15000); });
            for (int i = 0; i < 20; i++)
            {
                bool running = false;
                foreach (var process in Process.GetProcessesByName("explorer"))
                using (process)
                {
                    try { if (process.SessionId == session) running = true; }
                    catch (InvalidOperationException) { }
                }
                if (running) return;
                await Task.Delay(250);
            }
            SetStatus("▲ El Explorador no volvió solo: cierra sesión y vuelve a entrar", "Preferencias");
        }

        // ── Ceito: en pausa, solo para revertir; al entrar siempre pasa por un asistente.
        private bool _ceitoUnlocked;
        private int _ceitoStep;
        private string _ceitoRestoreStatus;
        private bool _ceitoChecking;
        private bool _ceitoConfirmed;
        private Func<Task<string>> _checkRestorePoint;
        private Action<string> _notifyPreference;
        private Func<Task> _restartExplorer;
        private Func<bool> _confirmRestart;
        private Func<string, bool> _runShutdown;
        private RotateTransform _ceitoWaitRotation;
        private int _ceitoDirection = 1;

        private void SetCeitoMotion(bool running)
        {
            if (_ceitoWaitRotation != null)
            {
                if (running && !_ceitoWaitRotation.HasAnimatedProperties)
                    _ceitoWaitRotation.BeginAnimation(RotateTransform.AngleProperty, new DoubleAnimation(0, 360, TimeSpan.FromSeconds(1.1)) { RepeatBehavior = RepeatBehavior.Forever });
                else if (!running && _ceitoWaitRotation.HasAnimatedProperties)
                    _ceitoWaitRotation.BeginAnimation(RotateTransform.AngleProperty, null);
            }
        }

        private FrameworkElement CeitoEmblem(string glyph, Color tint)
        {
            var fill = new RadialGradientBrush(Color.FromArgb(150, tint.R, tint.G, tint.B), Color.FromArgb(18, tint.R, tint.G, tint.B)) { GradientOrigin = new Point(0.35, 0.3) };
            var ring = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(1, 1) };
            ring.GradientStops.Add(new GradientStop(ColorHex("#4E101C"), 0));
            ring.GradientStops.Add(new GradientStop(ColorHex("#FF665D"), 0.3));
            ring.GradientStops.Add(new GradientStop(ColorHex("#FFC0A4"), 0.7));
            ring.GradientStops.Add(new GradientStop(ColorHex("#8D1529"), 1));
            fill.Freeze();
            ring.Freeze();
            return new Border { Width = 84, Height = 84, CornerRadius = new CornerRadius(42), Background = fill, BorderBrush = ring, BorderThickness = new Thickness(2.5), HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 0, 0, 14),
                Child = new TextBlock { Text = glyph, FontSize = 38, Foreground = Brushes.White, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center } };
        }

        private UIElement BuildCeitoView()
        {
            if (!_ceitoUnlocked) return BuildCeitoWizard();
            var root = new StackPanel();
            var section = _tweaks.Where(IsFrozen).ToList();
            StackPanel headStack;
            root.Children.Add(BuildTweaksHeader("Ceito · en pausa", section, false, out headStack));
            headStack.Children.Add(new Border { Background = RiskMedBg, CornerRadius = new CornerRadius(8), Padding = new Thickness(12, 10, 12, 10), Margin = new Thickness(0, 12, 0, 0),
                Child = new TextBlock { Text = "⚠ Sección experimental en pausa: no se pueden aplicar ajustes nuevos. Lo que se aplicó con Ceito, en este o en otro equipo y con cualquier versión de Blackwall, aparece como activo y se puede revertir.", Foreground = RiskMedText, FontSize = 12.5, TextWrapping = TextWrapping.Wrap } });
            AddSearchableGroups(root, headStack, (groups, filters) =>
            {
                AddTweakGroup(groups, filters, "Ceito", "solo para revertir", RiskMedText, section.Where(t => !GetBool(t, "retired")).ToList());
                AddTweakGroup(groups, filters, "Retirados", "aparecen solo mientras están aplicados", RiskHighText, section.Where(t => GetBool(t, "retired") && IsTweakOn(t)).ToList());
            });
            return root;
        }

        private UIElement BuildCeitoWizard()
        {
            var outer = new Grid { MinHeight = Math.Max(560, _mainScroll.ViewportHeight - 40) };
            Border card = CreateCardContainer();
            card.Width = 660;
            card.HorizontalAlignment = HorizontalAlignment.Center;
            card.VerticalAlignment = VerticalAlignment.Center;
            card.Padding = new Thickness(40, 30, 40, 26);
            card.CornerRadius = new CornerRadius(22);
            var bevel = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(1, 1) };
            bevel.GradientStops.Add(new GradientStop(ColorHex("#4E101C"), 0));
            bevel.GradientStops.Add(new GradientStop(ColorHex("#FF665D"), 0.25));
            bevel.GradientStops.Add(new GradientStop(ColorHex("#8D1529"), 0.53));
            bevel.GradientStops.Add(new GradientStop(ColorHex("#FFC0A4"), 0.78));
            bevel.GradientStops.Add(new GradientStop(ColorHex("#4E101C"), 1));
            card.BorderBrush = bevel;
            card.BorderThickness = new Thickness(2.5);
            bevel.Freeze();
            var halo = new RadialGradientBrush(Color.FromArgb(110, 224, 48, 63), Color.FromArgb(0, 224, 48, 63));
            halo.Freeze();
            outer.Background = halo;
            var stack = new StackPanel();
            stack.Children.Add(new TextBlock { Text = "Paso " + (_ceitoStep + 1) + " de 3", Foreground = TextSecondary, FontSize = 13, FontWeight = FontWeights.SemiBold, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 0, 0, 14) });
            if (_ceitoStep == 0) stack.Children.Add(CeitoEmblem("⚠", ColorHex("#FF5A4E")));
            if (_ceitoStep == 2) stack.Children.Add(CeitoEmblem("🛡", ColorHex("#FF7A5C")));
            var body = new StackPanel();
            Button back = CreateStyledButton("Atrás", false);
            Button next = CreateStyledButton("Siguiente", true);
            back.IsEnabled = _ceitoStep > 0;
            Func<string, double, Brush, TextBlock> text = (value, size, color) => new TextBlock { Text = value, FontSize = size, Foreground = color, TextWrapping = TextWrapping.Wrap, TextAlignment = TextAlignment.Center, Margin = new Thickness(0, 0, 0, 10) };
            if (_ceitoStep == 0)
            {
                body.Children.Add(text("Ceito es experimental", 22, TextPrimary));
                body.Children.Add(text("Esta parte de Blackwall todavía es totalmente experimental y no se recomienda usarla. Reúne ajustes de rendimiento que vinieron de Ceito Tweaks: muchos no tienen documentación oficial de Microsoft y algunos ya se retiraron porque no mejoraban nada o podían perjudicar al equipo.", 13, TextSecondary));
                body.Children.Add(text("Por ahora está en pausa: solo sirve para ver y revertir lo que ya se aplicó.", 13, TextPrimary));
            }
            else if (_ceitoStep == 1)
            {
                body.Children.Add(text("Punto de restauración", 22, TextPrimary));
                if (_ceitoRestoreStatus == null)
                {
                    if (!_ceitoChecking)
                    {
                        _ceitoChecking = true;
                        Func<Task> check = async () =>
                        {
                            await VerifyRestorePointAsync(true);
                            _ceitoChecking = false;
                            if (_activeTab == "ceito" && !_ceitoUnlocked) RenderCurrentTab();
                        };
                        var started = check();
                    }
                    var arc = new System.Windows.Shapes.Path { Data = Geometry.Parse("M 22,3 A 19,19 0 1 1 3,22"), Stroke = CyberCyanBrush, StrokeThickness = 3.5, Width = 44, Height = 44, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, RenderTransformOrigin = new Point(0.5, 0.5), HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 6, 0, 12) };
                    var spin = new RotateTransform();
                    _ceitoWaitRotation = spin;
                    arc.RenderTransform = spin;
                    body.Children.Add(arc);
                    body.Children.Add(text("Comprobando que exista un punto de restauración verificado…", 13, TextSecondary));
                }
                else if (_ceitoRestoreStatus == "ok")
                {
                    body.Children.Add(text("✓", 46, RiskLowText));
                    body.Children.Add(text(_restorePointRecord == null ? "Punto de restauración verificado." : "Punto de restauración verificado: " + RestorePointSummary() + ".", 13, TextPrimary));
                }
                else
                {
                    body.Children.Add(text("✗", 40, RiskHighText));
                    body.Children.Add(text(_ceitoRestoreStatus == "unavailable" ? "Abre Blackwall como administrador para comprobar y crear puntos de restauración." : _ceitoRestoreStatus == "deleted" ? "El punto de restauración que Blackwall verificó ya no existe." : "No hay un punto de restauración verificado.", 13, TextPrimary));
                    Button create = CreateStyledButton("Crear punto de restauración ahora", true);
                    create.HorizontalAlignment = HorizontalAlignment.Center;
                    create.IsEnabled = _ceitoRestoreStatus != "unavailable";
                    create.Click += async (s, e) => await RunUiActionAsync("restore", create, async () =>
                    {
                        await CreateRestorePointNowAsync();
                        SetRestorePointState(_restorePointRecord, _restorePointStatus, null);
                        RenderCurrentTab();
                    });
                    body.Children.Add(create);
                }
                var confirm = new CheckBox { IsChecked = _ceitoConfirmed, Foreground = TextPrimary, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 14, 0, 0), Content = new TextBlock { Text = "Confirmo que tengo un punto de restauración y que entiendo que Ceito es experimental", TextWrapping = TextWrapping.Wrap } };
                confirm.IsEnabled = _ceitoRestoreStatus == "ok";
                confirm.Click += (s, e) => { _ceitoConfirmed = confirm.IsChecked == true; next.IsEnabled = _ceitoConfirmed && _ceitoRestoreStatus == "ok"; };
                body.Children.Add(confirm);
                next.IsEnabled = _ceitoConfirmed && _ceitoRestoreStatus == "ok";
            }
            else
            {
                body.Children.Add(text("Continúas bajo tu propio riesgo", 22, TextPrimary));
                body.Children.Add(text("Te deseamos lo mejor. Antes de seguir, ten en cuenta:", 13, TextSecondary));
                foreach (string tip in new[] { "Revierte de uno en uno y comprueba que el equipo va bien antes del siguiente.", "Si algo va raro, «Restablecer todo» deja Windows con sus valores y el punto de restauración es tu red de seguridad.", "Cada operación queda en el registro de cambios con su comprobación.", "Reinicia el equipo después de revertir ajustes de energía o de servicios." })
                    body.Children.Add(new TextBlock { Text = "• " + tip, FontSize = 12.8, Foreground = TextPrimary, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(40, 0, 40, 6) });
                next.Content = "Entrar a Ceito";
            }
            stack.Children.Add(body);
            if (MotionAllowed)
            {
                // Steps slide in from the side they come from.
                var slide = new TranslateTransform();
                body.RenderTransform = slide;
                slide.BeginAnimation(TranslateTransform.XProperty, new DoubleAnimation(14 * _ceitoDirection, 0, TimeSpan.FromMilliseconds(200)) { EasingFunction = PageEase, FillBehavior = FillBehavior.Stop });
                body.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0.82, 1, TimeSpan.FromMilliseconds(200)) { FillBehavior = FillBehavior.Stop });
            }
            var actions = new DockPanel { Margin = new Thickness(0, 18, 0, 0), LastChildFill = false };
            DockPanel.SetDock(next, Dock.Right);
            actions.Children.Add(next);
            DockPanel.SetDock(back, Dock.Left);
            actions.Children.Add(back);
            back.Click += (s, e) => { _ceitoDirection = -1; _ceitoStep = Math.Max(0, _ceitoStep - 1); RenderCurrentTab(); };
            next.Click += (s, e) => { _ceitoDirection = 1; if (_ceitoStep < 2) _ceitoStep++; else _ceitoUnlocked = true; RenderCurrentTab(); };
            stack.Children.Add(actions);
            card.Child = stack;
            outer.Children.Add(card);
            UpdateAmbientMotion();
            return outer;
        }

        private UIElement BuildTweakCard(Dictionary<string, object> t)
        {
            string id = GetStr(t, "id");
            string risk = GetStr(t, "riskLevel");
            string shortTitle = GetStr(t, "shortTitle");
            if (string.IsNullOrEmpty(shortTitle)) shortTitle = GetStr(t, "title");
            string summary = GetStr(t, "summary");
            if (string.IsNullOrEmpty(summary)) summary = GetStr(t, "description");
            string affects = GetStr(t, "affects");
            string unmet = IsTweakOn(t) ? UnmetRequirement(t) : null;
            string warning = GetBool(t, "retired") ? "Retirado: " + GetStr(t, "retiredReason") + " Reviértelo para volver al valor anterior."
                : unmet != null && unmet != "aún no se ha identificado el equipo" ? "Está aplicado pero no corresponde a tu equipo (" + unmet + "). Reviértelo para volver a los valores de Windows."
                : TweakWarning(t);
            string subcat = GetStr(t, "subcategory");

            bool isApplied = _tweakStates.ContainsKey(id) && _tweakStates[id];
            bool stateKnown = _hardware != null && _loadedModules.Contains("tweaks") && _tweakStates.ContainsKey(id);

            Border card = CreateCardContainer();
            card.Tag = id;
            card.Margin = new Thickness(0, 0, 12, 12);


            StackPanel sp = new StackPanel();

            Button switchButton = CreateStyledButton(isApplied ? "Revertir" : IsFrozen(t) ? "En pausa" : "Aplicar", !isApplied && !IsFrozen(t));
            switchButton.IsEnabled = stateKnown;
            switchButton.ToolTip = "Cambiar el estado de " + shortTitle;
            System.Windows.Automation.AutomationProperties.SetName(switchButton, (isApplied ? "Revertir " : "Aplicar ") + shortTitle);
            switchButton.IsEnabled = stateKnown && !_pendingTweaks.Contains(id) && (isApplied || !IsFrozen(t));
            if (IsFrozen(t) && !isApplied) switchButton.ToolTip = "Ceito está en pausa: solo se pueden revertir los ajustes ya aplicados";
            if (_pendingTweaks.Contains(id)) switchButton.Content = isApplied ? "Revirtiendo…" : "Aplicando…";

            // 1. TÍTULO + ESTADO: contorno y etiqueta (Activo, En parte, Se aplicará) en lugar del punto de color.
            string riskLabel = risk == "high" ? "Riesgo alto" : risk == "medium" ? "Precaución" : "Riesgo bajo";
            bool frozen = IsFrozen(t);
            bool selectable = !frozen && GetStr(t, "section") == "winutil" && !IsPreference(t);
            DockPanel titleRow = new DockPanel { Margin = new Thickness(0, 0, 0, 3) };
            var stateText = new TextBlock { FontSize = 10.5, FontWeight = FontWeights.Bold };
            var stateChip = new Border { CornerRadius = new CornerRadius(10), Padding = new Thickness(8, 2, 8, 3), Margin = new Thickness(10, 1, 0, 0), VerticalAlignment = VerticalAlignment.Top, Child = stateText };
            DockPanel.SetDock(stateChip, Dock.Right);
            titleRow.Children.Add(stateChip);
            Action<bool> paintState = applied =>
            {
                string label = null;
                SolidColorBrush fg = null, bg = null;
                if (applied && _tweakPartial.Contains(id)) { label = "◐ En parte"; fg = RiskMedText; bg = RiskMedBg; }
                else if (applied) { label = "✓ Activo"; fg = RiskLowText; bg = RiskLowBg; }
                else if (_profileSelection.Contains(id)) { label = "◆ Se aplicará"; fg = CyberCyanBrush; bg = BgElevated; }
                stateChip.Visibility = label == null ? Visibility.Collapsed : Visibility.Visible;
                stateText.Text = label ?? "";
                if (label == null) { card.SetResourceReference(Border.BorderBrushProperty, "MaterialEdge"); card.BorderThickness = new Thickness(1); }
                else { stateText.Foreground = fg; stateChip.Background = bg; card.BorderBrush = fg; card.BorderThickness = new Thickness(2); }
                System.Windows.Automation.AutomationProperties.SetName(stateChip, label ?? "");
            };
            if (selectable)
            {
                CheckBox selectChk = new CheckBox
                {
                    IsChecked = _profileSelection.Contains(id),
                    VerticalAlignment = VerticalAlignment.Top,
                    Margin = new Thickness(0, 2, 8, 0),
                    Cursor = Cursors.Hand,
                    ToolTip = "Marcar para aplicar o revertir en lote"
                };
                System.Windows.Automation.AutomationProperties.SetName(selectChk, "Seleccionar " + shortTitle);
                _winutilCheckboxes[id] = selectChk;
                selectChk.Click += (s, e) =>
                {
                    _profileSelectionName = null;
                    if (selectChk.IsChecked == true) _profileSelection.Add(id);
                    else _profileSelection.Remove(id);
                    bool appliedNow = _tweakStates.ContainsKey(id) && _tweakStates[id];
                    paintState(appliedNow);
                    UpdateWinUtilActionBar();
                };
                DockPanel.SetDock(selectChk, Dock.Left);
                titleRow.Children.Add(selectChk);
            }
            TextBlock titleText = new TextBlock
            {
                Text = shortTitle,
                Foreground = TextPrimary,
                FontSize = 14,
                FontWeight = FontWeights.Bold,
                TextWrapping = TextWrapping.Wrap
            };
            titleRow.Children.Add(titleText);
            sp.Children.Add(titleRow);

            // 2. UNA LÍNEA CON EL BENEFICIO: el resumen técnico pasa a Detalles.
            string headline = null;
            if (t.ContainsKey("benefits") && t["benefits"] is IEnumerable)
                foreach (object bObj in (IEnumerable)t["benefits"]) { headline = Convert.ToString(bObj); if (!string.IsNullOrEmpty(headline)) break; }
            if (string.IsNullOrEmpty(headline)) headline = summary;
            sp.Children.Add(new TextBlock
            {
                Text = headline,
                Foreground = TextSecondary,
                FontSize = 12.5,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 6)
            });

            // 3. ETIQUETAS SOLO SI HAY ALGO QUE AVISAR (precaución, reinicio).
            string cautionText = (affects ?? "") + " " + (warning ?? "");
            WrapPanel chips = new WrapPanel { Margin = new Thickness(0, 0, 0, 4) };
            if ((risk == "medium" || risk == "high") && string.IsNullOrEmpty(warning))
            {
                Border riskChip = CreateBadge(risk == "high" ? "⚠ Riesgo alto" : "⚠ Precaución", risk);
                riskChip.ToolTip = string.IsNullOrWhiteSpace(cautionText) ? riskLabel : cautionText.Trim();
                riskChip.Margin = new Thickness(0, 0, 6, 2);
                chips.Children.Add(riskChip);
            }
            if (cautionText.IndexOf("reinici", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                Border restartChip = CreateBadge("↻ Requiere reiniciar", "medium");
                restartChip.Margin = new Thickness(0, 0, 6, 2);
                chips.Children.Add(restartChip);
            }
            if (chips.Children.Count > 0) sp.Children.Add(chips);

            // 4. CAJÓN DESPLEGABLE TÉCNICO (DRAWER)
            Button toggleDrawerBtn = new Button
            {
                Content = "Detalles ▾",
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                VerticalAlignment = VerticalAlignment.Center,
                Padding = new Thickness(0, 6, 4, 6),
                Foreground = CyberCyanBrush,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                Cursor = Cursors.Hand
            };
            System.Windows.Automation.AutomationProperties.SetName(toggleDrawerBtn, "Detalles de " + shortTitle);
            toggleDrawerBtn.SetResourceReference(FrameworkElement.StyleProperty, "FlatButton");

            StackPanel drawerPanel = new StackPanel
            {
                Visibility = Visibility.Collapsed,
                Margin = new Thickness(0, 4, 0, 6)
            };

            drawerPanel.Children.Add(new TextBlock
            {
                Text = summary,
                Foreground = TextPrimary,
                FontSize = 11.8,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 6)
            });

            // Descripción completa
            drawerPanel.Children.Add(new TextBlock
            {
                Text = GetStr(t, "description"),
                Foreground = TextSecondary,
                FontSize = 11.5,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 6)
            });

            // Beneficios técnicos
            if (t.ContainsKey("benefits") && t["benefits"] is IEnumerable)
            {
                StackPanel benPanel = new StackPanel { Margin = new Thickness(0, 0, 0, 6) };
                foreach (object bObj in (IEnumerable)t["benefits"])
                {
                    string bStr = Convert.ToString(bObj);
                    if (!string.IsNullOrEmpty(bStr))
                    {
                        benPanel.Children.Add(new TextBlock
                        {
                            Text = "✓ " + bStr,
                            Foreground = RiskLowText,
                            FontSize = 11,
                            FontWeight = FontWeights.SemiBold,
                            TextWrapping = TextWrapping.Wrap,
                            Margin = new Thickness(0, 1, 0, 1)
                        });
                    }
                }
                drawerPanel.Children.Add(benPanel);
            }

            // Advertencia técnica
            if (!string.IsNullOrEmpty(warning))
            {
                Border warnBox = new Border
                {
                    Background = RiskMedBg,
                    CornerRadius = new CornerRadius(5),
                    Padding = new Thickness(8, 5, 8, 5),
                    Margin = new Thickness(0, 0, 0, 6)
                };
                warnBox.Child = new TextBlock
                {
                    Text = "Precaución: " + warning,
                    Foreground = RiskMedText,
                    FontSize = 12,
                    TextWrapping = TextWrapping.Wrap
                };
                sp.Children.Add(warnBox); // safety contract: a risk warning is never hidden behind Detalles
            }
            if (!string.IsNullOrEmpty(affects))
                drawerPanel.Children.Add(new TextBlock { Text = "Afecta: " + affects, Foreground = RiskMedText, FontSize = 11, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 6) });
            if (!string.IsNullOrEmpty(subcat))
                drawerPanel.Children.Add(new TextBlock { Text = "Categoría: " + subcat, Foreground = TextSecondary, FontSize = 11, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 6) });

            // ID del tweak y tags
            Border idBadge = new Border
            {
                Background = BgElevated,
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(6, 2, 6, 2),
                HorizontalAlignment = HorizontalAlignment.Left
            };
            idBadge.Child = new TextBlock
            {
                Text = "Regla ID: " + id,
                Foreground = TextSecondary,
                FontSize = 9.8,
                FontFamily = new FontFamily("Consolas")
            };
            drawerPanel.Children.Add(idBadge);
            sp.Children.Add(drawerPanel);

            drawerPanel.Children.Add(new TextBlock { Text = "Reversión: " + (t.ContainsKey("undoOps") && ConvertToDictList(t["undoOps"]).Count > 0 ? "Al aplicarlo, Blackwall guarda tus valores actuales y Revertir los restaura; si no hay valores guardados, usa los del catálogo." : "este ajuste no declara una reversión automática."), Foreground = TextSecondary, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) });
            bool detailsOpen = false;
            toggleDrawerBtn.Click += (s, e) =>
            {
                detailsOpen = !detailsOpen;
                if (detailsOpen) AdaptiveCardGrid.SetExpanded(card, true);
                toggleDrawerBtn.Content = detailsOpen ? "Ocultar detalles ▴" : "Detalles ▾";
                drawerPanel.BeginAnimation(FrameworkElement.HeightProperty, null);
                drawerPanel.Height = double.NaN;
                if (detailsOpen)
                {
                    drawerPanel.Visibility = Visibility.Visible;
                    drawerPanel.Measure(new Size(Math.Max(160, card.ActualWidth - 36), double.PositiveInfinity));
                    if (MotionAllowed) drawerPanel.BeginAnimation(FrameworkElement.HeightProperty, new DoubleAnimation(0, drawerPanel.DesiredSize.Height, TimeSpan.FromMilliseconds(180)) { FillBehavior = FillBehavior.Stop, EasingFunction = PageEase });
                }
                else if (MotionAllowed)
                {
                    var close = new DoubleAnimation(drawerPanel.ActualHeight, 0, TimeSpan.FromMilliseconds(180)) { FillBehavior = FillBehavior.Stop };
                    close.Completed += (sender, args) => { if (!detailsOpen) { drawerPanel.Visibility = Visibility.Collapsed; AdaptiveCardGrid.SetExpanded(card, false); } };
                    drawerPanel.BeginAnimation(FrameworkElement.HeightProperty, close);
                }
                else { drawerPanel.Visibility = Visibility.Collapsed; AdaptiveCardGrid.SetExpanded(card, false); }
            };

            // 4. PIE DE TARJETA: Estado actual + botón Undo si activo
            DockPanel footer = new DockPanel { Margin = new Thickness(0, 4, 0, 0) };
            bool isPartial = isApplied && _tweakPartial.Contains(id);

            TextBlock statusText = new TextBlock
            {
                Text = !stateKnown ? "Pendiente de verificar" : isPartial ? "Aplicado en parte" : isApplied ? "Detectado como activo" : "No detectado como activo",
                ToolTip = "La detección usa los criterios del catálogo; no demuestra que todas las operaciones se hayan aplicado ni que se conserve tu configuración original.",
                Foreground = isPartial ? RiskMedText : isApplied ? RiskLowText : TextSecondary,
                FontWeight = isApplied ? FontWeights.Bold : FontWeights.Normal,
                FontSize = 11,
                TextWrapping = TextWrapping.Wrap,
                TextAlignment = TextAlignment.Right,
                VerticalAlignment = VerticalAlignment.Center
            };
            if (_tweakActionErrors.ContainsKey(id)) { statusText.Text = "No se completó: " + _tweakActionErrors[id]; statusText.Foreground = RiskHighText; }
            DockPanel.SetDock(switchButton, Dock.Right);
            switchButton.Margin = new Thickness(10, 0, 0, 0);
            footer.Children.Add(switchButton);
            DockPanel.SetDock(toggleDrawerBtn, Dock.Left);
            footer.Children.Add(toggleDrawerBtn);
            footer.Children.Add(statusText);
            Grid cardLayout = new Grid();
            cardLayout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            cardLayout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            cardLayout.Children.Add(sp);
            Grid.SetRow(footer, 1);
            cardLayout.Children.Add(footer);
            card.Child = cardLayout;
            paintState(isApplied);

            // Actualizador en caliente registrado para esta tarjeta (Cero saltos de scroll)
            Action<bool> updateCardUi = (bool applied) =>
            {
                bool nowPartial = applied && _tweakPartial.Contains(id);
                switchButton.Content = applied ? "Revertir" : frozen ? "En pausa" : "Aplicar";
                switchButton.IsEnabled = applied || !frozen;
                paintState(applied);
                switchButton.SetResourceReference(Control.BackgroundProperty, applied ? "MaterialButtonSurface" : "MaterialSilver");
                switchButton.Foreground = applied ? TextPrimary : SilverButtonText;
                System.Windows.Automation.AutomationProperties.SetName(switchButton, (applied ? "Revertir " : "Aplicar ") + shortTitle);
                AnimateEntrance(statusText, 2, 180);
                statusText.Text = nowPartial ? "Aplicado en parte" : applied ? "Detectado como activo" : "No detectado como activo";
                statusText.Foreground = nowPartial ? RiskMedText : applied ? RiskLowText : TextSecondary;
                statusText.FontWeight = applied ? FontWeights.Bold : FontWeights.Normal;
                UpdateWinUtilActionBar();
            };
            _tweakCardUpdaters[id] = updateCardUi;

            // Manejador del clic en el Switch Toggle
            switchButton.Click += async (s, e) =>
            {
                e.Handled = true;
                if (!stateKnown || (frozen && !(_tweakStates.ContainsKey(id) && _tweakStates[id])) || !_pendingTweaks.Add(id)) return;
                _tweakActionErrors.Remove(id);
                bool current = _tweakStates.ContainsKey(id) && _tweakStates[id];
                switchButton.IsEnabled = false;
                switchButton.Content = current ? "Revirtiendo…" : "Aplicando…";
                bool began = false;
                try
                {
                    if (!(began = TryBeginSystemChange("Interruptor · " + shortTitle + (current ? " (revertir)" : " (aplicar)")))) return;
                    if (!current && await _confirmApply(shortTitle, new List<Dictionary<string, object>> { t }) == null) return;
                    if (current && !_changes.Any(c => GetStr(c, "id") == id) && !_confirmCatalogRevert(t)) return;
                    await _executeTweakAction(t, !current);
                    if (ExplorerShellTweaks.Contains(id))
                    {
                        try
                        {
                            await _restartExplorer();
                            AppendLog("Se reinició el Explorador de Windows para reflejar «" + shortTitle + "».", "info", "Optimización");
                        }
                        catch (Exception ex) { AppendLog("No se pudo reiniciar el Explorador: " + ex.Message, "warn", "Optimización"); }
                    }
                }
                catch (Exception ex)
                {
                    _tweakActionErrors[id] = ex.Message;
                    statusText.Text = "No se completó: " + ex.Message;
                    statusText.Foreground = RiskHighText;
                    SetStatus("No se completó el ajuste", shortTitle);
                    AppendLog(ex.Message, "ERROR");
                }
                finally
                {
                    if (began) EndSystemChange();
                    _pendingTweaks.Remove(id);
                    bool nowApplied = _tweakStates.ContainsKey(id) && _tweakStates[id];
                    switchButton.IsEnabled = nowApplied || !frozen;
                    switchButton.Content = nowApplied ? "Revertir" : frozen ? "En pausa" : "Aplicar";
                    Action<bool> currentUpdater;
                    if (_tweakCardUpdaters.TryGetValue(id, out currentUpdater) && currentUpdater != updateCardUi) RenderCurrentTab();
                }
            };

            return card;
        }

        // --------------------------------------------------------------------
        // MÓDULO E: INSTALADOR DESATENDIDO DE APLICACIONES
        // --------------------------------------------------------------------
        private UIElement BuildAppsView()
        {
            StackPanel root = new StackPanel();

            // Encabezado unificado con MaterialCard + bisel metálico MaterialEdge (título, Actualizar todo, buscador y categorías con contador)
            Border headerCard = CreateCardContainer();
            headerCard.Padding = new Thickness(20, 18, 20, 14);
            headerCard.Margin = new Thickness(0, 0, 0, 14);
            StackPanel headerBody = new StackPanel();

            DockPanel titleRow = new DockPanel { Margin = new Thickness(0, 0, 0, 14) };
            Button upgradeAllBtn = CreateStyledButton("Actualizar todo", false);
            _upgradeAllButton = upgradeAllBtn;
            upgradeAllBtn.IsEnabled = _sessionAccount == null;
            ToolTipService.SetShowOnDisabled(upgradeAllBtn, true);
            upgradeAllBtn.ToolTip = _sessionAccount == null ? "Actualizar todas las aplicaciones mediante WinGet" : CrossAccountUpgradeWarning;
            upgradeAllBtn.VerticalAlignment = VerticalAlignment.Center;
            upgradeAllBtn.Click += async (s, e) => await RunUiActionAsync("software-batch", upgradeAllBtn, () => UpgradeAllAppsAsync());
            DockPanel.SetDock(upgradeAllBtn, Dock.Right);
            titleRow.Children.Add(upgradeAllBtn);

            StackPanel headingStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            headingStack.Children.Add(new TextBlock
            {
                Text = "Instalador de software",
                Foreground = TextPrimary,
                FontWeight = FontWeights.SemiBold,
                FontSize = 24,
                LineHeight = 30,
                TextWrapping = TextWrapping.Wrap
            });
            headingStack.Children.Add(new TextBlock
            {
                Text = "Modo automático · WinGet y respaldo HTTPS oficial",
                Foreground = TextSecondary,
                FontSize = 12.5,
                Margin = new Thickness(0, 4, 0, 0),
                TextWrapping = TextWrapping.Wrap
            });
            titleRow.Children.Add(headingStack);
            headerBody.Children.Add(titleRow);

            AdaptiveCardGrid grid = new AdaptiveCardGrid { Columns = 3 };
            var appEntries = new List<Tuple<UIElement, string, string>>();
            string[] appSearchFields = new[] { "name", "description", "wingetId", "publisher", "category", "tags", "workloads" };
            foreach (var item in _apps)
            {
                UIElement card = BuildAppCard(item);
                if (_pageCardBudget-- > 0) grid.Children.Add(card);
                else _deferredCards.Enqueue(new KeyValuePair<Panel, UIElement>(grid, card));
                string catName = GetStr(item, "category");
                string searchable = string.Join(" ", appSearchFields.Select(f => SearchableFieldText(item, f)));
                appEntries.Add(Tuple.Create(card, catName, searchable));
            }
            var empty = CreateBanner("Sin resultados", "Prueba otro nombre o categoría.");
            Action applyFilter = () =>
            {
                string query = _appSearchText ?? "";
                int visibleCount = 0;
                foreach (var entry in appEntries)
                {
                    bool catMatch = _appCategoryScope == "Todas" || string.Equals(entry.Item2, _appCategoryScope, StringComparison.OrdinalIgnoreCase);
                    bool queryMatch = query.Length == 0 || entry.Item3.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0;
                    bool show = catMatch && queryMatch;
                    entry.Item1.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
                    if (show) visibleCount++;
                }
                empty.Visibility = visibleCount == 0 ? Visibility.Visible : Visibility.Collapsed;
            };

            headerBody.Children.Add(CreateSectionSearch(_appSearchText, value => { _appSearchText = value; applyFilter(); }));

            WrapPanel catBar = new WrapPanel { Margin = new Thickness(0, 2, 0, 0) };
            var catButtons = new Dictionary<string, Button>(StringComparer.OrdinalIgnoreCase);
            Action syncCatButtons = () =>
            {
                foreach (var kv in catButtons)
                {
                    bool active = string.Equals(kv.Key, _appCategoryScope, StringComparison.OrdinalIgnoreCase);
                    kv.Value.Foreground = active ? SilverButtonText : TextPrimary;
                    kv.Value.SetResourceReference(Control.BackgroundProperty, active ? "MaterialSilver" : "MaterialButtonSurface");
                }
            };
            foreach (string cat in _appCategories)
            {
                string cCopy = cat;
                int catCount = cCopy == "Todas"
                    ? _apps.Count
                    : _apps.Count(a => string.Equals(GetStr(a, "category"), cCopy, StringComparison.OrdinalIgnoreCase));
                Button catBtn = CreateStyledButton(cCopy + " · " + catCount, _appCategoryScope == cCopy);
                catBtn.Margin = new Thickness(0, 0, 8, 6);
                catBtn.Click += (s, e) =>
                {
                    if (string.Equals(_appCategoryScope, cCopy, StringComparison.OrdinalIgnoreCase)) return;
                    _appCategoryScope = cCopy;
                    syncCatButtons();
                    applyFilter();
                };
                catButtons[cCopy] = catBtn;
                catBar.Children.Add(catBtn);
            }
            headerBody.Children.Add(catBar);
            headerCard.Child = headerBody;
            root.Children.Add(headerCard);

            // Barra contextual de lote (MaterialCard con bisel metálico: solo aparece al seleccionar apps o durante una operación activa)
            Border batchBar = CreateCardContainer();
            batchBar.Padding = new Thickness(16, 10, 16, 10);
            batchBar.Margin = new Thickness(0, 0, 0, 14);
            _softwareBatchBar = batchBar;

            DockPanel batchDock = new DockPanel();
            WrapPanel batchActions = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };

            Button clearSelBtn = CreateStyledButton("Limpiar", false);
            clearSelBtn.Padding = new Thickness(12, 6, 12, 6);
            clearSelBtn.Margin = new Thickness(0, 0, 8, 0);
            clearSelBtn.ToolTip = "Quitar la selección de todas las aplicaciones";
            clearSelBtn.Click += (s, e) =>
            {
                var prev = _selectedApps.ToList();
                _selectedApps.Clear();
                SyncAppSelectionVisuals(prev);
            };
            _clearSoftwareSelectionButton = clearSelBtn;
            batchActions.Children.Add(clearSelBtn);

            Button installSelectedBtn = CreateStyledButton("Instalar (" + _selectedApps.Count + ")", true);
            installSelectedBtn.Padding = new Thickness(14, 6, 14, 6);
            installSelectedBtn.ToolTip = "Instalar o actualizar las aplicaciones seleccionadas (automático: WinGet con respaldo HTTPS oficial)";
            _installSelectedButton = installSelectedBtn;
            installSelectedBtn.Click += async (s, e) => await RunUiActionAsync("software-batch", installSelectedBtn, () => InstallSelectedAppsBatchAsync());
            batchActions.Children.Add(installSelectedBtn);

            Button cancelSoftwareBtn = CreateStyledButton(_softwareInstallerRunning ? "Instalador en curso…" : "Cancelar", false);
            cancelSoftwareBtn.Padding = new Thickness(12, 6, 12, 6);
            cancelSoftwareBtn.ToolTip = _softwareInstallerRunning ? "No se puede cancelar mientras se ejecuta el instalador" : "Cancelar la descarga o instalación de software en curso";
            cancelSoftwareBtn.Margin = new Thickness(8, 0, 0, 0);
            cancelSoftwareBtn.Visibility = _softwareCancel != null ? Visibility.Visible : Visibility.Collapsed;
            cancelSoftwareBtn.IsEnabled = _softwareCancel != null && !_softwareInstallerRunning && !_softwareCancel.IsCancellationRequested;
            cancelSoftwareBtn.Click += (s, e) => CancelSoftwareOperation();
            _cancelSoftwareButton = cancelSoftwareBtn;
            batchActions.Children.Add(cancelSoftwareBtn);

            DockPanel.SetDock(batchActions, Dock.Right);
            batchDock.Children.Add(batchActions);

            TextBlock batchSummary = new TextBlock
            {
                Foreground = TextPrimary,
                FontSize = 13,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            };
            _softwareBatchSummary = batchSummary;
            batchDock.Children.Add(batchSummary);
            batchBar.Child = batchDock;
            UpdateSoftwareBatchBar();
            root.Children.Add(batchBar);

            applyFilter();
            root.Children.Add(empty);
            root.Children.Add(grid);
            var startup = new Expander { Header = "Programas de inicio", Foreground = TextPrimary, FontSize = 14, FontWeight = FontWeights.SemiBold, IsExpanded = _startupExpanded };
            if (_startupExpanded) startup.Content = BuildStartupEntries();
            startup.Expanded += (s, e) =>
            {
                _startupExpanded = true;
                if (startup.Content == null) startup.Content = BuildStartupEntries();
            };
            startup.Collapsed += (s, e) => _startupExpanded = false;
            var startupCard = CreateCardContainer();
            startupCard.Margin = new Thickness(0, 8, 0, 0);
            startupCard.Child = startup;
            root.Children.Add(startupCard);
            return root;
        }

        private static Dictionary<string, ImageSource> _iconCache = new Dictionary<string, ImageSource>();
        private static string[] _embeddedResourceNames;
        private static readonly SolidColorBrush IconTileBgDark = CreateFrozenBrush(26, 32, 44);
        private static readonly SolidColorBrush SilverButtonText = CreateFrozenBrush(24, 34, 50);
        private static readonly SolidColorBrush IconTileBgLight = CreateFrozenBrush(244, 246, 249);
        private static readonly SolidColorBrush IconTileBorderDark = CreateFrozenBrush(46, 54, 70);
        private static readonly SolidColorBrush IconTileBorderLight = CreateFrozenBrush(222, 228, 238);
        private static SolidColorBrush CreateFrozenBrush(byte r, byte g, byte b)
        {
            var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
            brush.Freeze();
            return brush;
        }

        // Only the icons embedded in the executable: nothing is read from writable folders or downloaded.
        private ImageSource GetAppIconSource(Dictionary<string, object> a)
        {
            string id = GetStr(a, "id");
            if (string.IsNullOrEmpty(id)) return null;

            ImageSource cached;
            if (_iconCache.TryGetValue(id, out cached) && cached != null)
                return cached;

            string iconName = GetStr(a, "icon");
            if (string.IsNullOrEmpty(iconName)) iconName = id + ".png";

            // 1. Recursos embebidos en el binario (0 ms, 100% offline y seguro)
            try
            {
                var asm = Assembly.GetExecutingAssembly();
                if (_embeddedResourceNames == null) _embeddedResourceNames = asm.GetManifestResourceNames();
                foreach (string name in _embeddedResourceNames)
                {
                    if (name.EndsWith(iconName, StringComparison.OrdinalIgnoreCase) ||
                        name.EndsWith(id + ".png", StringComparison.OrdinalIgnoreCase))
                    {
                        using (var stream = asm.GetManifestResourceStream(name))
                        {
                            if (stream != null)
                            {
                                var bi = new BitmapImage();
                                bi.BeginInit();
                                bi.DecodePixelWidth = 64;
                                bi.CacheOption = BitmapCacheOption.OnLoad;
                                bi.StreamSource = stream;
                                bi.EndInit();
                                bi.Freeze();
                                _iconCache[id] = bi;
                                return bi;
                            }
                        }
                    }
                }
            }
            catch { }

            return null;
        }

        private UIElement BuildAppCard(Dictionary<string, object> a)
        {
            string id = GetStr(a, "id");
            string appName = GetStr(a, "name");
            string pub = GetStr(a, "publisher");
            string desc = GetStr(a, "description");
            string wgId = GetStr(a, "wingetId");
            bool isSelected = _selectedApps.Contains(id);
            bool isInstalled = _installedApps.ContainsKey(id) && GetBool(_installedApps[id], "installed");
            string ver = isInstalled ? GetStr(_installedApps[id], "version") : "";
            bool wingetOnly = string.IsNullOrWhiteSpace(GetStr(a, "fallbackUrl"));

            Border card = CreateCardContainer();
            card.Tag = id;
            card.Padding = new Thickness(14, 12, 14, 12);
            card.Margin = new Thickness(0, 0, 10, 10);
            if (isSelected) card.BorderBrush = AccentBrush;
            else if (isInstalled) card.BorderBrush = RiskLowText;

            // Detalles completos en tooltip para mantener la tarjeta limpia y minimalista
            List<string> tipLines = new List<string>();
            if (!string.IsNullOrWhiteSpace(desc)) tipLines.Add(desc);
            string metaTip = string.Join(" · ", new[] { pub, wgId }.Where(x => !string.IsNullOrWhiteSpace(x)));
            if (!string.IsNullOrWhiteSpace(metaTip)) tipLines.Add(metaTip);
            if (tipLines.Count > 0) card.ToolTip = string.Join("\n", tipLines);

            StackPanel sp = new StackPanel();

            // Header compacto: Icono + Nombre (+ badges solo si aplica) a la izquierda, Checkbox a la derecha
            DockPanel header = new DockPanel();
            CheckBox chk = new CheckBox
            {
                IsChecked = isSelected,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(8, 0, 0, 0),
                Cursor = Cursors.Hand
            };
            System.Windows.Automation.AutomationProperties.SetName(chk, "Seleccionar " + appName);
            _appCheckboxes[id] = chk;
            _appCards[id] = card;
            chk.Click += (s, e) =>
            {
                if (chk.IsChecked == true) _selectedApps.Add(id);
                else _selectedApps.Remove(id);
                if (chk.IsChecked == true) card.BorderBrush = AccentBrush;
                else if (isInstalled) card.BorderBrush = RiskLowText;
                else card.SetResourceReference(Border.BorderBrushProperty, "MaterialEdge");
                UpdateSoftwareBatchBar();
            };
            DockPanel.SetDock(chk, Dock.Right);
            header.Children.Add(chk);

            Border iconContainer = new Border
            {
                Width = 40,
                Height = 40,
                CornerRadius = new CornerRadius(9),
                Background = _isDark ? IconTileBgDark : IconTileBgLight,
                BorderBrush = _isDark ? IconTileBorderDark : IconTileBorderLight,
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 10, 0),
                VerticalAlignment = VerticalAlignment.Center
            };

            Grid iconGrid = new Grid();
            Image img = new Image
            {
                Width = 28,
                Height = 28,
                Stretch = Stretch.Uniform,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
            RenderOptions.SetBitmapScalingMode(img, BitmapScalingMode.Linear);

            string initial = (appName + " ").Substring(0, 1).ToUpperInvariant();
            TextBlock fallbackInitial = new TextBlock
            {
                Text = initial,
                FontWeight = FontWeights.Bold,
                FontSize = 16,
                Foreground = CyberCyanBrush,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Visibility = Visibility.Collapsed
            };
            iconGrid.Children.Add(fallbackInitial);
            iconGrid.Children.Add(img);
            iconContainer.Child = iconGrid;

            ImageSource src = GetAppIconSource(a);
            if (src != null) img.Source = src;
            else fallbackInitial.Visibility = Visibility.Visible;

            Grid brandStack = new Grid();
            brandStack.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            brandStack.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            brandStack.Children.Add(iconContainer);

            StackPanel titleStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            titleStack.Children.Add(new TextBlock
            {
                Text = appName,
                Foreground = TextPrimary,
                FontSize = 13,
                FontWeight = FontWeights.SemiBold,
                TextWrapping = TextWrapping.Wrap
            });

            if (isInstalled || wingetOnly)
            {
                WrapPanel badges = new WrapPanel { Margin = new Thickness(0, 4, 0, 0) };
                if (isInstalled)
                {
                    badges.Children.Add(new Border
                    {
                        Background = RiskLowBg,
                        BorderBrush = RiskLowText,
                        BorderThickness = new Thickness(1),
                        CornerRadius = new CornerRadius(4),
                        Padding = new Thickness(5, 1, 5, 1),
                        Margin = new Thickness(0, 0, 6, 0),
                        Child = new TextBlock
                        {
                            Text = string.IsNullOrWhiteSpace(ver) ? "✓ Instalado" : "✓ " + ver,
                            Foreground = RiskLowText,
                            FontSize = 9.5,
                            FontWeight = FontWeights.SemiBold
                        }
                    });
                }
                if (wingetOnly)
                {
                    badges.Children.Add(new Border
                    {
                        Background = RiskMedBg,
                        BorderBrush = RiskMedText,
                        BorderThickness = new Thickness(1),
                        CornerRadius = new CornerRadius(4),
                        Padding = new Thickness(5, 1, 5, 1),
                        ToolTip = "Se instala automáticamente mediante WinGet.",
                        Child = new TextBlock
                        {
                            Text = "Solo WinGet",
                            Foreground = RiskMedText,
                            FontSize = 9.5,
                            FontWeight = FontWeights.SemiBold
                        }
                    });
                }
                titleStack.Children.Add(badges);
            }

            brandStack.Children.Add(titleStack);
            Grid.SetColumn(titleStack, 1);
            header.Children.Add(brandStack);
            sp.Children.Add(header);

            Button workloadBtn = null;
            var workloads = a.ContainsKey("workloads") ? ConvertToDictList(a["workloads"]) : new List<Dictionary<string, object>>();
            if (workloads.Count > 0)
            {
                HashSet<string> chosenSet;
                if (!_selectedWorkloads.TryGetValue(id, out chosenSet) || chosenSet == null)
                {
                    chosenSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    _selectedWorkloads[id] = chosenSet;
                }
                bool drawerOpen = _workloadDrawersOpen.Contains(id);
                Func<string> toggleLabel = () =>
                {
                    int n = FilterAllowedWorkloads(a, chosenSet).Count;
                    return "Motores (" + (n > 0 ? n.ToString() : "básico") + ") " + (drawerOpen ? "▴" : "▾");
                };
                workloadBtn = CreateStyledButton(toggleLabel(), false);
                workloadBtn.Padding = new Thickness(10, 4, 10, 4);
                workloadBtn.FontSize = 11;
                workloadBtn.HorizontalAlignment = HorizontalAlignment.Left;
                workloadBtn.VerticalAlignment = VerticalAlignment.Center;
                workloadBtn.ToolTip = "Seleccionar cargas de trabajo / motores de Visual Studio";
                System.Windows.Automation.AutomationProperties.SetName(workloadBtn, "Motores de " + appName);

                StackPanel workloadList = new StackPanel
                {
                    Visibility = drawerOpen ? Visibility.Visible : Visibility.Collapsed,
                    Margin = new Thickness(2, 8, 0, 2)
                };
                foreach (var w in workloads)
                {
                    string wId = GetStr(w, "id");
                    string wLabel = GetStr(w, "label");
                    string wDetail = GetStr(w, "detail");
                    CheckBox wChk = new CheckBox
                    {
                        IsChecked = chosenSet.Contains(wId),
                        Foreground = TextPrimary,
                        FontSize = 11,
                        Margin = new Thickness(0, 2, 0, 2),
                        Cursor = Cursors.Hand,
                        Tag = wId,
                        ToolTip = string.IsNullOrEmpty(wDetail) ? wLabel : wDetail,
                        Content = new TextBlock
                        {
                            Text = wLabel,
                            TextWrapping = TextWrapping.Wrap,
                            FontSize = 11,
                            Foreground = TextSecondary
                        }
                    };
                    wChk.Click += (s, e) =>
                    {
                        if (wChk.IsChecked == true) chosenSet.Add(wId);
                        else chosenSet.Remove(wId);
                        workloadBtn.Content = toggleLabel();
                    };
                    workloadList.Children.Add(wChk);
                }
                workloadBtn.Click += (s, e) =>
                {
                    drawerOpen = !drawerOpen;
                    if (drawerOpen) _workloadDrawersOpen.Add(id);
                    else _workloadDrawersOpen.Remove(id);
                    workloadList.Visibility = drawerOpen ? Visibility.Visible : Visibility.Collapsed;
                    workloadBtn.Content = toggleLabel();
                    AdaptiveCardGrid.SetExpanded(card, drawerOpen);
                };
                sp.Children.Add(workloadList);
                if (drawerOpen) AdaptiveCardGrid.SetExpanded(card, true);
            }

            DockPanel footer = new DockPanel { LastChildFill = false, Margin = new Thickness(0, 10, 0, 0) };
            Button singleBtn = CreateStyledButton(isInstalled ? "Actualizar" : "Instalar", false);
            singleBtn.Padding = new Thickness(12, 4, 12, 4);
            singleBtn.FontSize = 11.5;
            singleBtn.IsEnabled = _softwareCancel == null;
            _appInstallButtons.Add(singleBtn);
            singleBtn.Click += async (s, e) => await RunUiActionAsync("software-batch", singleBtn, () => InstallSingleAppAsync(a));
            DockPanel.SetDock(singleBtn, Dock.Right);
            footer.Children.Add(singleBtn);

            if (workloadBtn != null)
            {
                DockPanel.SetDock(workloadBtn, Dock.Left);
                footer.Children.Add(workloadBtn);
            }

            var cardLayout = new Grid();
            cardLayout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            cardLayout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            cardLayout.Children.Add(sp);
            Grid.SetRow(footer, 1);
            cardLayout.Children.Add(footer);
            card.Child = cardLayout;
            return card;
        }

        // --------------------------------------------------------------------
        // MÓDULO D: MONITOR DE SCRIPTS EN VIVO
        // --------------------------------------------------------------------
        private DockPanel CardTitle(string glyph, string text, UIElement right = null)
        {
            var line = new DockPanel { Margin = new Thickness(0, 0, 0, 12) };
            if (right != null) { DockPanel.SetDock(right, Dock.Right); line.Children.Add(right); }
            var title = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            title.Children.Add(new TextBlock { Text = glyph, FontFamily = NavIconFont, FontSize = 16, Foreground = CyberCyanBrush, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 0) });
            title.Children.Add(new TextBlock { Text = text, Foreground = TextPrimary, FontSize = 15, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center });
            line.Children.Add(title);
            return line;
        }

        private Action CaptureMonitorControls()
        {
            var rows = _activityLogRows;
            var scroll = _activityLogScroll;
            var empty = _activityLogEmpty;
            var operations = _activityOpsPanel;
            var summary = _activitySummary;
            var processes = _monitorProcessPanel;
            var title = _monitorProcessTitle;
            return () =>
            {
                _activityLogRows = rows; _activityLogScroll = scroll; _activityLogEmpty = empty;
                _activityOpsPanel = operations; _activitySummary = summary;
                _monitorProcessPanel = processes; _monitorProcessTitle = title;
                RefreshLogRows();
                RefreshActivityUi();
                RebuildProcessList();
            };
        }

        private static class LogTemplates
        {
            internal static readonly ItemsPanelTemplate Panel;
            internal static readonly ControlTemplate Scroll;
            internal static readonly DataTemplate Row;

            static LogTemplates()
            {
                var source = (ItemsControl)System.Windows.Markup.XamlReader.Parse(@"
                <ItemsControl xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'>
                    <ItemsControl.ItemsPanel><ItemsPanelTemplate><VirtualizingStackPanel Margin='0,0,8,0'/></ItemsPanelTemplate></ItemsControl.ItemsPanel>
                    <ItemsControl.Template><ControlTemplate TargetType='ItemsControl'>
                        <ScrollViewer x:Name='Scroll' Background='Transparent' PanningMode='VerticalOnly' CanContentScroll='True' VerticalScrollBarVisibility='Auto' HorizontalScrollBarVisibility='Disabled' Focusable='False'><ItemsPresenter/></ScrollViewer>
                    </ControlTemplate></ItemsControl.Template>
                    <ItemsControl.ItemTemplate><DataTemplate>
                        <TextBlock TextWrapping='Wrap' FontSize='12.5' Margin='0,0,0,5' Foreground='{Binding Text}'><Run Text='{Binding Time, Mode=OneWay}' FontFamily='Consolas' FontSize='11.5' Foreground='{Binding Muted}'/><Run Text='   •  ' FontWeight='Bold' FontSize='14' Foreground='{Binding Dot}'/><Run Text='{Binding Source, Mode=OneWay}' FontWeight='SemiBold' FontSize='11.5' Foreground='{Binding Muted}'/><Run Text='   '/><Run Text='{Binding Message, Mode=OneWay}'/></TextBlock>
                    </DataTemplate></ItemsControl.ItemTemplate>
                </ItemsControl>");
                Panel = source.ItemsPanel; Panel.Seal();
                Scroll = source.Template; Scroll.Seal();
                Row = source.ItemTemplate; Row.Seal();
            }
        }

        private UIElement BuildMonitorView()
        {
            StackPanel root = new StackPanel();

            // 1. CABECERA COMPACTA
            Border head = CreateCardContainer();
            head.Margin = new Thickness(0, 0, 0, 14);
            head.Padding = new Thickness(20, 16, 20, 16);
            var headStack = new StackPanel();
            headStack.Children.Add(new TextBlock { Text = "Actividad", Foreground = TextPrimary, FontSize = 22, FontWeight = FontWeights.SemiBold });
            _activitySummary = new TextBlock { Foreground = TextSecondary, FontSize = 12.5, Margin = new Thickness(0, 6, 0, 0) };
            headStack.Children.Add(_activitySummary);
            head.Child = headStack;
            root.Children.Add(head);

            // 2. OPERACIONES
            Border opsCard = CreateCardContainer();
            opsCard.Margin = new Thickness(0, 0, 0, 14);
            var opsStack = new StackPanel();
            opsStack.Children.Add(CardTitle("", "Operaciones"));
            _activityOpsPanel = new StackPanel();
            opsStack.Children.Add(_activityOpsPanel);
            opsCard.Child = opsStack;
            root.Children.Add(opsCard);
            RefreshActivityUi();

            // 3. REGISTRO
            Border logCard = CreateCardContainer();
            logCard.Margin = new Thickness(0, 0, 0, 14);
            var logStack = new StackPanel();
            var logActions = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Button copyBtn = CreateLinkButton("Copiar");
            copyBtn.Click += (s, e) => { try { Clipboard.SetText(ActivityLogText()); SetStatus("Registro copiado al portapapeles", "Listo"); } catch (Exception ex) { AppendLog("No se pudo copiar el registro: " + ex.Message, "warn", "Sistema"); } };
            Button exportBtn = CreateLinkButton("Exportar .log");
            exportBtn.Click += (s, e) =>
            {
                var dialog = new SaveFileDialog { FileName = "Blackwall-actividad-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".log", Filter = "Registro (*.log)|*.log|Texto (*.txt)|*.txt" };
                if (dialog.ShowDialog(this) != true) return;
                try { File.WriteAllText(dialog.FileName, ActivityLogText(), new UTF8Encoding(false)); AppendLog("Registro exportado en " + dialog.FileName, "info", "Sistema"); }
                catch (Exception ex) { AppendLog("No se pudo exportar el registro: " + ex.Message, "error", "Sistema"); }
            };
            Button clearBtn = CreateLinkButton("Limpiar");
            clearBtn.Click += (s, e) => { _activityLog.Clear(); RefreshLogRows(); };
            foreach (var b in new[] { copyBtn, exportBtn, clearBtn }) { b.Margin = new Thickness(8, 0, 0, 0); logActions.Children.Add(b); }
            logStack.Children.Add(CardTitle("", "Registro", logActions));

            var filters = new WrapPanel { Margin = new Thickness(0, 0, 0, 10) };
            foreach (var option in new[] { new[] { "all", "Todo" }, new[] { "problems", "Errores y avisos" }, new[] { "Optimización", "Optimizaciones" }, new[] { "Instalación", "Instalaciones" }, new[] { "Sistema", "Sistema" }, new[] { "Seguridad", "Seguridad" } })
            {
                string key = option[0];
                var filter = CreateStyledButton(option[1], _activityFilter == key);
                filter.Margin = new Thickness(0, 0, 8, 6);
                filter.Click += (s, e) =>
                {
                    _activityFilter = key;
                    foreach (Button button in filters.Children)
                    {
                        button.Foreground = button == filter ? SilverButtonText : TextPrimary;
                        button.SetResourceReference(Control.BackgroundProperty, button == filter ? "MaterialSilver" : "MaterialButtonSurface");
                    }
                    RefreshLogRows();
                };
                filters.Children.Add(filter);
            }
            logStack.Children.Add(filters);

            var logSurface = new Border { Background = BgApp, BorderBrush = BorderSubtle, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10), Padding = new Thickness(14, 12, 6, 12) };
            var logGrid = new Grid();
            // Virtualized: only the ~15 visible lines are laid out and drawn, however long the log is.
            _activityLogRows = new ItemsControl { MaxHeight = 320, ItemsPanel = LogTemplates.Panel, Template = LogTemplates.Scroll, ItemTemplate = LogTemplates.Row };
            VirtualizingStackPanel.SetIsVirtualizing(_activityLogRows, true);
            VirtualizingStackPanel.SetVirtualizationMode(_activityLogRows, VirtualizationMode.Recycling);
            ScrollViewer.SetCanContentScroll(_activityLogRows, true);
            _activityLogRows.ItemsSource = _activityRows;
            _activityLogRows.ApplyTemplate();
            _activityLogScroll = (ScrollViewer)_activityLogRows.Template.FindName("Scroll", _activityLogRows);
            _activityLogScroll.PreviewMouseWheel += ChainWheelToPage;
            _activityLogEmpty = new TextBlock { Text = "Sin entradas para este filtro.", Foreground = TextSecondary, FontSize = 12.5, Margin = new Thickness(0, 4, 0, 0), IsHitTestVisible = false };
            logGrid.Children.Add(_activityLogRows);
            logGrid.Children.Add(_activityLogEmpty);
            logSurface.Child = logGrid;
            logStack.Children.Add(logSurface);
            logCard.Child = logStack;
            root.Children.Add(logCard);
            RefreshLogRows();

            // 4. SCRIPTS EN SEGUNDO PLANO
            Border scriptsCard = CreateCardContainer();
            var scriptsStack = new StackPanel();
            Button refreshBtn = CreateLinkButton("↻ Actualizar");
            refreshBtn.Click += async (s, e) => await RefreshLiveScriptsNativeAsync();
            var titleLine = CardTitle("", "Scripts en segundo plano", refreshBtn);
            _monitorProcessTitle = (TextBlock)((StackPanel)titleLine.Children[titleLine.Children.Count - 1]).Children[1];
            scriptsStack.Children.Add(titleLine);
            scriptsStack.Children.Add(new TextBlock { Text = "PowerShell, cmd y Windows Script Host abiertos por cualquier programa. Se actualiza cada 3 s mientras esta pantalla está abierta.", Foreground = TextSecondary, FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, -6, 0, 12) });
            _monitorProcessPanel = new StackPanel();
            scriptsStack.Children.Add(_monitorProcessPanel);
            scriptsCard.Child = scriptsStack;
            root.Children.Add(scriptsCard);
            RebuildProcessList();
            return root;
        }

        // Scroll chaining: at its top or bottom the log hands the wheel/touchpad to the page instead of swallowing it.
        private void ChainWheelToPage(object sender, MouseWheelEventArgs e)
        {
            var inner = (ScrollViewer)sender;
            bool atLimit = e.Delta < 0 ? inner.VerticalOffset >= inner.ScrollableHeight - 0.5 : inner.VerticalOffset <= 0.5;
            if (!atLimit) return;
            e.Handled = true;
            // Re-raise above the log list so it bubbles straight to the page's smooth scroller.
            var outside = _activityLogRows == null ? null : VisualTreeHelper.GetParent(_activityLogRows) as UIElement;
            if (outside != null) outside.RaiseEvent(new MouseWheelEventArgs(e.MouseDevice, e.Timestamp, e.Delta) { RoutedEvent = UIElement.MouseWheelEvent, Source = inner });
        }

        private void RebuildProcessList()
        {
            if (_monitorProcessPanel == null) return;
            _monitorProcessPanel.Children.Clear();
            _monitorProcessMemoryLabels.Clear();
            if (_monitorProcessTitle != null) _monitorProcessTitle.Text = "Scripts en segundo plano · " + _liveScripts.Count;
            if (_liveScripts.Count == 0)
            {
                _monitorProcessPanel.Children.Add(new TextBlock { Text = "No hay scripts ejecutándose en segundo plano.", Foreground = TextSecondary, FontSize = 12.5 });
                return;
            }
            foreach (var p in _liveScripts) _monitorProcessPanel.Children.Add(BuildProcessRow(p));
        }

        private UIElement BuildProcessRow(Dictionary<string, object> p)
        {
            int pid = GetInt(p, "pid");
            string name = GetStr(p, "name");
            string lower = name.ToLowerInvariant();
            string glyph = lower.Contains("powershell") || lower.Contains("pwsh") ? "" : lower == "cmd.exe" ? "" : "";
            var row = new Border { Background = BgApp, BorderBrush = BorderSubtle, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10), Padding = new Thickness(14, 10, 12, 10), Margin = new Thickness(0, 0, 0, 8) };
            var stack = new StackPanel();
            var line = new DockPanel();

            var actions = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            Button endBtn = CreateStyledButton("Terminar", false);
            endBtn.Padding = new Thickness(14, 4, 14, 4);
            System.Windows.Automation.AutomationProperties.SetName(endBtn, "Terminar " + name + " PID " + pid);
            actions.Children.Add(endBtn);
            DockPanel.SetDock(actions, Dock.Right);
            line.Children.Add(actions);

            var identity = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            identity.Children.Add(new TextBlock { Text = glyph, FontFamily = NavIconFont, FontSize = 15, Foreground = TextSecondary, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 0) });
            identity.Children.Add(new TextBlock { Text = name, Foreground = TextPrimary, FontSize = 13.5, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0) });
            var meta = new TextBlock { Text = ProcessMetaText(p), Foreground = TextSecondary, FontSize = 12, VerticalAlignment = VerticalAlignment.Center };
            _monitorProcessMemoryLabels[pid] = meta;
            identity.Children.Add(meta);
            line.Children.Add(identity);
            stack.Children.Add(line);

            string command = GetStr(p, "commandLine");
            var commandText = new TextBlock { Text = command, Foreground = TextSecondary, FontFamily = new FontFamily("Consolas"), FontSize = 11.5, TextTrimming = TextTrimming.CharacterEllipsis, Margin = new Thickness(25, 6, 0, 0), ToolTip = command };
            stack.Children.Add(commandText);
            Button expand = CreateLinkButton("Ver comando");
            expand.HorizontalAlignment = HorizontalAlignment.Left;
            expand.Margin = new Thickness(21, 2, 0, 0);
            expand.FontSize = 11.5;
            expand.Click += (s, e) =>
            {
                bool open = commandText.TextWrapping == TextWrapping.NoWrap;
                commandText.TextWrapping = open ? TextWrapping.Wrap : TextWrapping.NoWrap;
                commandText.TextTrimming = open ? TextTrimming.None : TextTrimming.CharacterEllipsis;
                expand.Content = open ? "Ocultar comando" : "Ver comando";
            };
            stack.Children.Add(expand);

            // Killing a process can close the app that owns it: confirm inline before doing it.
            var confirm = new Border { Background = RiskHighBg, CornerRadius = new CornerRadius(8), Padding = new Thickness(12, 8, 12, 8), Margin = new Thickness(0, 8, 0, 0), Visibility = Visibility.Collapsed };
            var confirmLine = new DockPanel();
            var confirmButtons = new StackPanel { Orientation = Orientation.Horizontal };
            Button yes = CreateStyledButton("Terminar", true);
            yes.Padding = new Thickness(14, 4, 14, 4);
            yes.Margin = new Thickness(8, 0, 0, 0);
            Button no = CreateLinkButton("Cancelar");
            no.Margin = new Thickness(8, 0, 0, 0);
            confirmButtons.Children.Add(no);
            confirmButtons.Children.Add(yes);
            DockPanel.SetDock(confirmButtons, Dock.Right);
            confirmLine.Children.Add(confirmButtons);
            confirmLine.Children.Add(new TextBlock { Text = "¿Terminar " + name + " (PID " + pid + ")? Puede cerrar el programa que lo abrió.", Foreground = RiskHighText, FontSize = 12.5, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center });
            confirm.Child = confirmLine;
            stack.Children.Add(confirm);
            endBtn.Click += (s, e) => { confirm.Visibility = Visibility.Visible; endBtn.IsEnabled = false; no.Focus(); };
            no.Click += (s, e) => { confirm.Visibility = Visibility.Collapsed; endBtn.IsEnabled = true; endBtn.Focus(); };
            yes.Click += async (s, e) =>
            {
                yes.IsEnabled = false;
                try { Process.GetProcessById(pid).Kill(); AppendLog(name + " (PID " + pid + ") terminado.", "info", "Procesos"); }
                catch (Exception ex) { AppendLog("No se pudo terminar " + name + " (PID " + pid + "): " + ex.Message, "warn", "Procesos"); }
                await RefreshLiveScriptsNativeAsync();
            };

            row.Child = stack;
            return row;
        }

        // --------------------------------------------------------------------
        // MÓDULO C: SEGURIDAD Y RESTAURACIÓN
        // --------------------------------------------------------------------
        private UIElement BuildSafetyView()
        {
            StackPanel root = new StackPanel();
            root.Children.Add(CreateBanner(
                "Seguridad y recuperación",
                "Protege el sistema antes de hacer cambios y elige cómo recuperarlo si surge un problema."
            ));

            Border rpCard = CreateCardContainer();
            rpCard.Margin = new Thickness(0, 0, 0, 14);
            StackPanel rpStack = new StackPanel();
            rpStack.Children.Add(new TextBlock { Text = "Protección del sistema", Foreground = TextPrimary, FontWeight = FontWeights.SemiBold, FontSize = 18 });
            rpStack.Children.Add(new TextBlock { Text = "Blackwall comprueba el punto de restauración antes de aplicar cambios al sistema y pide uno nuevo si el anterior se borró.", Foreground = TextSecondary, FontSize = 12.5, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 6, 0, 10) });
            bool pointGone = _restorePointRecord != null && _restorePointStatus == "deleted";
            bool verified = _restorePointRecord != null && _restorePointStatus == "ok";
            rpStack.Children.Add(new TextBlock
            {
                Text = _restorePointRecord == null ? "Punto verificado: ninguno todavía (se pedirá antes del primer cambio)" : pointGone ? "⚠ El punto " + RestorePointSummary() + " ya no está en Windows: crea uno nuevo" : (verified ? "Punto verificado: " : "Punto sin verificar: ") + RestorePointSummary(),
                Foreground = pointGone ? RiskHighText : verified ? RiskLowText : TextSecondary,
                FontSize = 12.3, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 12)
            });

            Button createRpBtn = CreateStyledButton("Crear punto de restauración", true);
            createRpBtn.HorizontalAlignment = HorizontalAlignment.Left;
            createRpBtn.FontSize = 14;
            createRpBtn.Padding = new Thickness(18, 10, 18, 10);
            createRpBtn.ToolTip = "Crea un punto de restauración mediante la API de Windows SRSetRestorePointW.";
            createRpBtn.Click += async (s, e) => await RunUiActionAsync("restore", createRpBtn, () => CreateRestorePointNowAsync());
            rpStack.Children.Add(createRpBtn);
            rpCard.Child = rpStack;
            root.Children.Add(rpCard);

            Border restoreCard = CreateCardContainer();
            restoreCard.Margin = new Thickness(0, 0, 0, 14);
            var restoreStack = new StackPanel();
            restoreStack.Children.Add(new TextBlock { Text = "Restaurar Windows o el registro", Foreground = TextPrimary, FontWeight = FontWeights.SemiBold, FontSize = 16 });
            restoreStack.Children.Add(new TextBlock { Text = "Restaurar sistema de Windows usa un punto para recuperar archivos del sistema, controladores, programas instalados y configuración. Los archivos personales se conservan.", Foreground = TextSecondary, FontSize = 12.5, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 6, 0, 10) });
            Button rstruiBtn = CreateStyledButton("Restaurar sistema", false);
            rstruiBtn.HorizontalAlignment = HorizontalAlignment.Left;
            rstruiBtn.Click += (s, e) => { try { Process.Start(SystemToolPath("rstrui.exe")); } catch (System.ComponentModel.Win32Exception ex) { AppendLog("No se pudo abrir Restaurar sistema: " + ex.Message, "WARN"); } };
            restoreStack.Children.Add(rstruiBtn);
            restoreStack.Children.Add(new TextBlock { Text = "Copia del registro", Foreground = TextPrimary, FontWeight = FontWeights.SemiBold, FontSize = 13, Margin = new Thickness(0, 12, 0, 4) });
            restoreStack.Children.Add(new TextBlock { Text = "Si guardaste un archivo .reg, impórtalo desde el Editor del Registro de Windows. Windows combina las claves y valores del archivo con el registro actual.", Foreground = TextSecondary, FontSize = 12.5, TextWrapping = TextWrapping.Wrap });
            restoreCard.Child = restoreStack;
            root.Children.Add(restoreCard);
            root.Children.Add(BuildChangesCard());

            Border repairCard = CreateCardContainer();
            repairCard.Margin = new Thickness(0, 0, 0, 14);
            StackPanel repStack = new StackPanel();
            repStack.Children.Add(new TextBlock { Text = "Diagnóstico y mantenimiento", Foreground = TextPrimary, FontWeight = FontWeights.Bold, FontSize = 14, TextWrapping = TextWrapping.Wrap });
            repStack.Children.Add(new TextBlock { Text = "Invoca directamente las herramientas nativas de mantenimiento de Microsoft.", Foreground = TextSecondary, FontSize = 12.3, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 6, 0, 12) });

            WrapPanel repBtns = new WrapPanel();
            Button sfcBtn = CreateStyledButton("Ejecutar SFC /verifyonly", false);
            sfcBtn.Margin = new Thickness(0, 0, 8, 8);
            sfcBtn.Click += async (s, e) => await RunUiActionAsync("safety-sfc", sfcBtn, async () =>
            {
                SetStatus("Ejecutando SFC...", "sfc.exe /verifyonly");
                if (await RunOperationAsync("Verificar archivos de Windows (SFC)", "Sistema", op => Task.Run(() => { StepOperation(op, "sfc.exe /verifyonly · puede tardar varios minutos"); return "SFC: " + LastMeaningfulLines(RunSystemToolDirect("sfc.exe", "/verifyonly"), 2); })))
                    SetStatus("● Verificación SFC finalizada", "Listo");
            });
            repBtns.Children.Add(sfcBtn);

            Button dismBtn = CreateStyledButton("Ejecutar DISM /CheckHealth", false);
            dismBtn.Margin = new Thickness(0, 0, 8, 8);
            dismBtn.Click += async (s, e) => await RunUiActionAsync("safety-dism", dismBtn, async () =>
            {
                SetStatus("Ejecutando DISM...", "DISM.exe /CheckHealth");
                if (await RunOperationAsync("Comprobar la imagen de Windows (DISM)", "Sistema", op => Task.Run(() => { StepOperation(op, "DISM /Online /Cleanup-Image /CheckHealth"); return "DISM: " + LastMeaningfulLines(RunSystemToolDirect("DISM.exe", "/Online /Cleanup-Image /CheckHealth"), 2); })))
                    SetStatus("● Diagnóstico DISM finalizado", "Listo");
            });
            repBtns.Children.Add(dismBtn);

            Button dnsBtn = CreateStyledButton("Limpiar caché DNS", false);
            dnsBtn.Margin = new Thickness(0, 0, 8, 8);
            dnsBtn.Click += async (s, e) => await RunUiActionAsync("safety-dns", dnsBtn, async () =>
            {
                SetStatus("Limpiando caché DNS...", "ipconfig.exe /flushdns");
                if (await RunOperationAsync("Limpiar la caché DNS", "Sistema", op => Task.Run(() => { StepOperation(op, "ipconfig /flushdns"); return "DNS: " + LastMeaningfulLines(RunSystemToolDirect("ipconfig.exe", "/flushdns"), 1); })))
                    SetStatus("● Caché DNS limpiada", "Listo");
            });
            repBtns.Children.Add(dnsBtn);

            repStack.Children.Add(repBtns);
            repairCard.Child = repStack;
            root.Children.Add(repairCard);

            Border listCard = CreateCardContainer();
            StackPanel listStack = new StackPanel();
            listStack.Children.Add(new TextBlock
            {
                Text = "Puntos de Restauración Registrados en C:\\ (" + _restorePoints.Count + ")",
                Foreground = TextPrimary,
                FontWeight = FontWeights.Bold,
                FontSize = 14,
                Margin = new Thickness(0, 0, 0, 8)
            });

            if (_restorePoints.Count == 0)
            {
                listStack.Children.Add(new TextBlock
                {
                    Text = "Windows aún no muestra puntos de restauración disponibles.",
                    Foreground = TextSecondary,
                    FontSize = 12.3,
                    TextWrapping = TextWrapping.Wrap
                });
            }
            else
            {
                foreach (var pt in _restorePoints)
                {
                    listStack.Children.Add(new TextBlock
                    {
                        Text = "#" + GetStr(pt, "sequenceNumber") + "  —  " + GetStr(pt, "description") + "   (" + GetStr(pt, "creationTime") + ")",
                        Foreground = TextPrimary,
                        FontFamily = new FontFamily("Consolas"),
                        FontSize = 12.2,
                        Margin = new Thickness(0, 3, 0, 3)
                    });
                }
            }
            listCard.Child = listStack;
            root.Children.Add(listCard);
            return root;
        }

        // What Blackwall changed and still can undo exactly, newest first.
        private Border BuildChangesCard()
        {
            Border card = CreateCardContainer();
            card.Margin = new Thickness(0, 0, 0, 14);
            StackPanel stack = new StackPanel();
            stack.Children.Add(new TextBlock { Text = "Revertir cambios de Blackwall", Foreground = TextPrimary, FontWeight = FontWeights.SemiBold, FontSize = 16, Margin = new Thickness(0, 0, 0, 6) });
            stack.Children.Add(new TextBlock { Text = "«Revertir todo» recupera los valores guardados en el registro de cambios de Blackwall. «Restablecer todo lo de Blackwall» también busca ajustes de WinUtil y Ceito de versiones anteriores e intenta devolverlos a sus valores predeterminados cuando los puede identificar.", Foreground = TextSecondary, FontSize = 12.5, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) });

            WrapPanel actions = new WrapPanel { Margin = new Thickness(0, 0, 0, 10) };
            // Covers what older versions applied without a journal too: the problem fixer's main button.
            Button resetAll = CreateStyledButton("Restablecer todo lo de Blackwall", false);
            resetAll.Margin = new Thickness(0, 0, 8, 8);
            resetAll.ToolTip = "Deshace todos los ajustes de Blackwall de este equipo, de cualquier versión, y vuelve a los valores de Windows";
            resetAll.Click += async (s, e) => await RunUiActionAsync("tweaks-batch", resetAll, ResetEverythingAsync);
            actions.Children.Add(resetAll);

            Button revertAll = CreateStyledButton(_changes.Count == 0 ? "Revertir todo" : "Revertir todo (" + _changes.Count + ")", false);
            revertAll.Margin = new Thickness(0, 0, 8, 8);
            revertAll.IsEnabled = _changes.Count > 0;
            revertAll.Click += async (s, e) => await RunUiActionAsync("tweaks-batch", revertAll, RevertAllChangesAsync);
            actions.Children.Add(revertAll);

            Button repairPowerButton = CreateStyledButton("Reparar plan de energía", false);
            repairPowerButton.Margin = new Thickness(0, 0, 8, 8);
            repairPowerButton.ToolTip = "Crea una copia del plan Equilibrado con el procesador al 100 % y la activa; antes guarda copia de todos tus planes";
            repairPowerButton.Click += async (s, e) => await RunUiActionAsync("tweaks-batch", repairPowerButton, RepairPowerPlanAsync);
            actions.Children.Add(repairPowerButton);

            Button exportState = CreateStyledButton("Exportar estado de los ajustes", false);
            exportState.Margin = new Thickness(0, 0, 8, 8);
            exportState.ToolTip = "Guarda en el Escritorio un informe con cada ajuste y cada valor: ahora, de Blackwall y de Windows";
            exportState.Click += async (s, e) => await RunUiActionAsync("tweaks-report", exportState, ExportTweakStateAsync);
            actions.Children.Add(exportState);

            stack.Children.Add(actions);
            if (_changes.Count == 0) stack.Children.Add(new TextBlock { Text = "No hay cambios pendientes de revertir.", Foreground = TextSecondary, FontSize = 12.3 });
            foreach (var change in _changes.AsEnumerable().Reverse())
                stack.Children.Add(new TextBlock { Text = GetStr(change, "at") + "  ·  " + GetStr(change, "title") + "  ·  " + ConvertToDictList(change["restoreOps"]).Count + " valores guardados", Foreground = TextPrimary, FontSize = 12.2, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 3, 0, 3) });
            card.Child = stack;
            return card;
        }

        // ====================================================================
        // MOTOR REAL DE AUTO-ACTUALIZACIÓN REMOTA (OTA) EN BINARIO PORTABLE
        // ====================================================================
        private string GetConfiguredOtaManifestUrl()
        {
            return GetStr(_versionInfo, "updateManifestUrl");
        }

        internal void ReportOtaRollback(string stage)
        {
            SetStatus("Actualización no completada; versión anterior conservada.", "Consulta la consola");
            AppendLog("Se inició la versión anterior. Registro de actualización: " + Path.Combine(stage, "result.txt"), "OTA");
        }

        private bool IsNewerVersion(string remoteVersion, string localVersion)
        {
            return OtaProtocol.ParseVersion(remoteVersion) > OtaProtocol.ParseVersion(localVersion);
        }

        private async Task<OtaRelease> FetchSignedReleaseAsync(string url, string stage, System.Threading.CancellationToken cancel, bool retain = false)
        {
            string manifest = Path.Combine(stage, "update.json");
            FileStream stageLock = null;
            try
            {
                if (!retain) stageLock = OtaInstaller.AcquireStageLock(stage);
                await OtaDownload.Fetch(url, manifest, 262144, 0, null, cancel);
                return OtaProtocol.Verify(File.ReadAllBytes(manifest), OtaProtocol.PublicKey());
            }
            finally
            {
                if (stageLock != null) { try { stageLock.Dispose(); } catch { } }
                if (!retain) { try { OtaInstaller.CleanStage(stage); } catch { } }
            }
        }

        private async Task CheckRemoteOtaAsync(bool silentOnUpToDate)
        {
            try
            {
                var release = await FetchSignedReleaseAsync(GetConfiguredOtaManifestUrl(), OtaInstaller.NewStage(), System.Threading.CancellationToken.None);
                if (IsNewerVersion(release.Version, Assembly.GetExecutingAssembly().GetName().Version.ToString(3)))
                {
                    _availableRelease = release;
                    _otaBtn.Content = "Actualizar a v" + release.Version;
                    _otaBtn.ToolTip = "Paquete firmado disponible. Abre Actualizaciones para revisarlo.";
                    AppendLog("Versión firmada disponible: " + release.Version, "OTA");
                    AnnounceAvailableUpdate();
                }
            }
            catch (Exception ex) { if (!silentOnUpToDate) AppendLog(ex.Message, "OTA"); }
        }

        private void AnnounceAvailableUpdate()
        {
            if (_availableRelease == null || _announcedRelease == _availableRelease.Version || _otaDialog != null || !IsLoaded || !IsVisible || WindowState == WindowState.Minimized) return;
            _announcedRelease = _availableRelease.Version;
            if (_otaNotice != null) _rootGrid.Children.Remove(_otaNotice);
            var content = new StackPanel();
            content.Children.Add(new TextBlock { Text = "Actualización disponible · " + _availableRelease.Version, FontWeight = FontWeights.SemiBold, Foreground = TextPrimary, TextWrapping = TextWrapping.Wrap });
            content.Children.Add(new TextBlock { Text = "Revisa las novedades cuando quieras.", Foreground = TextSecondary, Margin = new Thickness(0, 4, 0, 8), TextWrapping = TextWrapping.Wrap });
            var actions = new StackPanel { Orientation = Orientation.Horizontal };
            var open = CreateStyledButton("Ver novedades", true);
            var later = CreateStyledButton("Más tarde", false); later.Margin = new Thickness(8, 0, 0, 0);
            Action dismiss = () => { if (_otaNotice != null) _rootGrid.Children.Remove(_otaNotice); _otaNotice = null; };
            open.Click += (s, e) => { dismiss(); ShowOtaUpdateDialog(); };
            later.Click += (s, e) => dismiss();
            actions.Children.Add(open); actions.Children.Add(later); content.Children.Add(actions);
            _otaNotice = CreateCardContainer(); _otaNotice.Child = content; _otaNotice.Width = 350; _otaNotice.Margin = new Thickness(16); _otaNotice.HorizontalAlignment = HorizontalAlignment.Right; _otaNotice.VerticalAlignment = VerticalAlignment.Bottom;
            Grid.SetRowSpan(_otaNotice, Math.Max(1, _rootGrid.RowDefinitions.Count)); Grid.SetColumnSpan(_otaNotice, Math.Max(1, _rootGrid.ColumnDefinitions.Count)); Panel.SetZIndex(_otaNotice, int.MaxValue - 1);
            _rootGrid.Children.Add(_otaNotice);
        }

        private void ShowOtaUpdateDialog()
        {
            if (_otaInProgress) { SetStatus("La actualización está en curso", "Consulta el progreso"); return; }
            if (_otaDialog != null) { _otaDialog.Activate(); return; }
            if (_otaNotice != null) { _rootGrid.Children.Remove(_otaNotice); _otaNotice = null; }
            IInputElement previousFocus = Keyboard.FocusedElement;
            Window dialog = CreateOtaUpdateDialog();
            _otaDialog = dialog;
            SetModalBackdrop(true);
            try { dialog.ShowDialog(); }
            finally { _otaDialog = null; SetModalBackdrop(false); if (previousFocus != null) Keyboard.Focus(previousFocus); }
        }

        private Border _modalScrim;

        private Border CreateOtaProgress(Action cancel, out TextBlock message, out ProgressBar bar, out Button action)
        {
            var content = new StackPanel();
            content.Children.Add(new TextBlock { Text = "Actualizando Blackwall", Foreground = TextPrimary, FontWeight = FontWeights.SemiBold, FontSize = 15 });
            message = new TextBlock { Text = "Preparando descarga…", Foreground = TextSecondary, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 6, 0, 8) };
            System.Windows.Automation.AutomationProperties.SetLiveSetting(message, System.Windows.Automation.AutomationLiveSetting.Polite);
            content.Children.Add(message);
            bar = new ProgressBar { Height = 5, Maximum = 100, Foreground = CyberCyanBrush, Background = BgElevated, IsIndeterminate = MotionAllowed };
            System.Windows.Automation.AutomationProperties.SetName(bar, "Progreso de descarga de la actualización");
            content.Children.Add(bar);
            action = CreateStyledButton("Cancelar", false); action.HorizontalAlignment = HorizontalAlignment.Right; action.Margin = new Thickness(0, 8, 0, 0);
            action.Click += (s, e) => cancel(); content.Children.Add(action);
            var panel = CreateCardContainer(); panel.Child = content; panel.Width = 350; panel.Margin = new Thickness(16); panel.HorizontalAlignment = HorizontalAlignment.Right; panel.VerticalAlignment = VerticalAlignment.Bottom;
            Grid.SetRowSpan(panel, Math.Max(1, _rootGrid.RowDefinitions.Count)); Grid.SetColumnSpan(panel, Math.Max(1, _rootGrid.ColumnDefinitions.Count)); Panel.SetZIndex(panel, int.MaxValue - 1);
            _rootGrid.Children.Add(panel);
            AnimateEntrance(panel, 4, 180);
            return panel;
        }

        // Same dimming as the former 55 % opacity (content blended toward the app background) without a
        // full-window blur, which re-rendered the whole window every time anything underneath changed.
        private void SetModalBackdrop(bool visible)
        {
            if (visible && _modalScrim == null)
            {
                _modalScrim = new Border { Background = BgApp, Opacity = 0.45, IsHitTestVisible = false };
                Grid.SetRowSpan(_modalScrim, Math.Max(1, _rootGrid.RowDefinitions.Count));
                Grid.SetColumnSpan(_modalScrim, Math.Max(1, _rootGrid.ColumnDefinitions.Count));
                Panel.SetZIndex(_modalScrim, int.MaxValue);
                _rootGrid.Children.Add(_modalScrim);
            }
            else if (!visible && _modalScrim != null)
            {
                _rootGrid.Children.Remove(_modalScrim);
                _modalScrim = null;
            }
        }

        // Topics come from a short "Tema: texto" prefix: the signed manifest is a flat list and old clients reject new fields.
        internal static List<KeyValuePair<string, List<string>>> GroupReleaseNotes(IEnumerable<string> notes)
        {
            var groups = new List<KeyValuePair<string, List<string>>>();
            foreach (string raw in notes)
            {
                string note = (raw ?? "").Trim();
                if (note.Length == 0) continue;
                var match = Regex.Match(note, @"\A(\p{Lu}\p{L}*(?: \p{L}+){0,2}): (.+)\z", RegexOptions.Singleline);
                bool topical = match.Success && match.Groups[1].Length <= 24;
                string topic = topical ? match.Groups[1].Value : "Novedades";
                var group = groups.FirstOrDefault(g => g.Key == topic);
                if (group.Value == null) { group = new KeyValuePair<string, List<string>>(topic, new List<string>()); groups.Add(group); }
                group.Value.Add(topical ? match.Groups[2].Value : note);
            }
            return groups;
        }

        private void FillReleaseSheet(Grid sheet, IEnumerable<string> notes)
        {
            var groups = GroupReleaseNotes(notes);
            if (groups.Count == 1 && groups[0].Value.Count > 3)
            {
                var all = groups[0].Value; int half = (all.Count + 1) / 2;
                groups = new List<KeyValuePair<string, List<string>>> { new KeyValuePair<string, List<string>>(groups[0].Key, all.Take(half).ToList()), new KeyValuePair<string, List<string>>("", all.Skip(half).ToList()) };
            }
            // Keep the topics in order and break where the two columns come out closest in length.
            Func<KeyValuePair<string, List<string>>, int> weight = g => 60 + g.Value.Sum(n => n.Length + 30);
            int total = groups.Sum(weight), left = 0, split = 0, gap = total;
            for (int i = 0; i < groups.Count; i++)
            {
                left += weight(groups[i]);
                if (Math.Abs(total - 2 * left) < gap) { gap = Math.Abs(total - 2 * left); split = i + 1; }
            }
            bool twoColumns = groups.Count > 1 && groups.Sum(g => g.Value.Count) > 3;
            if (!twoColumns) split = groups.Count;
            var columns = new[] { new StackPanel(), new StackPanel() };
            for (int i = 0; i < groups.Count; i++)
            {
                var column = columns[i < split ? 0 : 1];
                if (groups[i].Key.Length > 0)
                    column.Children.Add(new TextBlock { Text = groups[i].Key.ToUpperInvariant(), Foreground = CyberCyanBrush, FontSize = 11, FontWeight = FontWeights.Bold, Margin = new Thickness(0, column.Children.Count == 0 ? 0 : 12, 0, 4) });
                foreach (string note in groups[i].Value)
                {
                    var row = new DockPanel { Margin = new Thickness(0, 2, 0, 3) };
                    var bullet = new TextBlock { Text = "•", Foreground = TextSecondary, FontSize = 12, Width = 12 };
                    DockPanel.SetDock(bullet, Dock.Left); row.Children.Add(bullet);
                    row.Children.Add(new TextBlock { Text = note, Foreground = TextPrimary, FontSize = 12.5, LineHeight = 17, TextWrapping = TextWrapping.Wrap });
                    column.Children.Add(row);
                }
            }
            sheet.Children.Clear(); sheet.ColumnDefinitions.Clear();
            if (!twoColumns) { sheet.Children.Add(columns[0]); return; }
            sheet.ColumnDefinitions.Add(new ColumnDefinition());
            sheet.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            sheet.ColumnDefinitions.Add(new ColumnDefinition());
            columns[0].Margin = new Thickness(0, 0, 14, 0); columns[1].Margin = new Thickness(14, 0, 0, 0);
            var rule = new Border { Width = 1, Background = BorderSubtle };
            Grid.SetColumn(rule, 1); Grid.SetColumn(columns[1], 2);
            sheet.Children.Add(columns[0]); sheet.Children.Add(rule); sheet.Children.Add(columns[1]);
        }

        private Window CreateOtaUpdateDialog()
        {
            string installed = Assembly.GetExecutingAssembly().GetName().Version.ToString(3);
            var dialog = new Window { Title = "Actualizaciones de Blackwall", Width = Math.Min(680, SystemParameters.WorkArea.Width - 32), Height = Math.Min(620, SystemParameters.WorkArea.Height - 40), WindowStyle = WindowStyle.None, ResizeMode = ResizeMode.NoResize, Owner = this, WindowStartupLocation = WindowStartupLocation.CenterOwner, Background = BgApp, Foreground = TextPrimary, FontFamily = FontFamily, Icon = Icon };
            WindowChrome.SetWindowChrome(dialog, new WindowChrome { CaptionHeight = 0, CornerRadius = new CornerRadius(18), GlassFrameThickness = new Thickness(0), ResizeBorderThickness = new Thickness(0) });
            dialog.Resources = Resources;
            KeyboardNavigation.SetTabNavigation(dialog, KeyboardNavigationMode.Cycle);
            var cancel = new System.Threading.CancellationTokenSource();
            var cancellation = cancel.Token;
            bool busy = false;
            bool handedOff = false;
            string activeStage = null;
            dialog.PreviewKeyDown += (s, e) => { if (e.Key == Key.Escape) { dialog.Close(); e.Handled = true; } };
            dialog.Closed += (s, e) => { try { cancel.Cancel(); } finally { cancel.Dispose(); } if (!handedOff && activeStage != null) { try { File.WriteAllText(Path.Combine(activeStage, "cancelled"), "1"); } catch { } } };
            var hero = new StackPanel();
            var brand = new DockPanel { Margin = new Thickness(0, 0, 0, 14) };
            brand.MouseLeftButtonDown += (s, e) => { if (e.LeftButton == MouseButtonState.Pressed) dialog.DragMove(); };
            var dismiss = CreateWindowControlButton(GlyphClose, "Posponer actualización", () => dialog.Close(), true);
            DockPanel.SetDock(dismiss, Dock.Right); brand.Children.Add(dismiss);
            brand.Children.Add(new Image { Source = Icon, Width = 30, Height = 30, Margin = new Thickness(0, 0, 10, 0) });
            brand.Children.Add(new TextBlock { Text = "BLACKWALL", Foreground = TextPrimary, FontSize = 11, FontWeight = FontWeights.Bold, VerticalAlignment = VerticalAlignment.Center });
            brand.Children.Add(new TextBlock { Text = "|", Foreground = BorderSubtle, FontSize = 13, Margin = new Thickness(10, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center });
            brand.Children.Add(new TextBlock { Text = "Notas de versión", Foreground = TextSecondary, FontSize = 12, VerticalAlignment = VerticalAlignment.Center });
            hero.Children.Add(brand);
            OtaRelease available = _availableRelease != null && IsNewerVersion(_availableRelease.Version, installed) ? _availableRelease : null;
            var titleRow = new DockPanel();
            var version = new TextBlock { Text = "Instalada: " + installed, Foreground = TextSecondary, FontSize = 12, VerticalAlignment = VerticalAlignment.Bottom, Margin = new Thickness(12, 0, 0, 4) };
            DockPanel.SetDock(version, Dock.Right); titleRow.Children.Add(version);
            var heading = new TextBlock { Foreground = TextPrimary, FontSize = 24, FontWeight = FontWeights.SemiBold };
            titleRow.Children.Add(heading);
            hero.Children.Add(titleRow);
            var subtitleRow = new DockPanel { Margin = new Thickness(0, 4, 0, 0) };
            var notesToggle = CreateLinkButton(""); notesToggle.FontSize = 12; notesToggle.VerticalAlignment = VerticalAlignment.Center;
            DockPanel.SetDock(notesToggle, Dock.Right); subtitleRow.Children.Add(notesToggle);
            var subtitle = new TextBlock { Foreground = TextSecondary, FontSize = 13, VerticalAlignment = VerticalAlignment.Center };
            subtitleRow.Children.Add(subtitle);
            hero.Children.Add(subtitleRow);
            var heroFrame = new Border { Child = hero, Padding = new Thickness(28, 20, 28, 14), BorderBrush = BorderSubtle, BorderThickness = new Thickness(0, 0, 0, 1) };
            var body = new Grid { Margin = new Thickness(28, 16, 28, 16) };
            string manifestUrl = GetConfiguredOtaManifestUrl();
            var status = new TextBlock { Text = available != null ? "✓  Firma verificada" : "Comprueba si hay una versión nueva.", Foreground = TextSecondary, TextWrapping = TextWrapping.Wrap, FontSize = 12.5, Margin = new Thickness(0, 0, 0, 10) };
            System.Windows.Automation.AutomationProperties.SetLiveSetting(status, System.Windows.Automation.AutomationLiveSetting.Polite);
            var progress = new ProgressBar { Height = 5, Maximum = 100, Foreground = CyberCyanBrush, Background = BgElevated, Margin = new Thickness(0, 0, 0, 10), Visibility = Visibility.Collapsed };
            var installedNotes = _versionInfo != null && _versionInfo.ContainsKey("changelog") ? _versionInfo["changelog"] as System.Collections.IEnumerable : null;
            var installedLines = installedNotes == null ? new List<string>() : installedNotes.Cast<object>().Select(x => Convert.ToString(x)).Where(x => !string.IsNullOrWhiteSpace(x)).ToList();
            bool showingInstalled = false;
            Action showNotes = () =>
            {
                bool hasNew = available != null && IsNewerVersion(available.Version, installed);
                bool showNew = hasNew && !showingInstalled;
                var lines = showNew ? available.Notes.Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries).Where(x => !string.IsNullOrWhiteSpace(x)).ToList() : installedLines;
                FillReleaseSheet(body, lines);
                heading.Inlines.Clear();
                heading.Inlines.Add(new System.Windows.Documents.Run("Qué cambia en "));
                heading.Inlines.Add(new System.Windows.Documents.Run(showNew ? available.Version : installed) { Foreground = CyberCyanBrush });
                string count = lines.Count == 1 ? "La nota" : "Las " + lines.Count + " notas";
                subtitle.Text = lines.Count == 0 ? "No hay notas disponibles para esta versión." : showNew ? count + ", en una sola vista." : count + " de la versión instalada.";
                notesToggle.Visibility = hasNew ? Visibility.Visible : Visibility.Collapsed;
                if (hasNew) notesToggle.Content = showingInstalled ? "Ver novedades de la " + available.Version : "Ver notas de la " + installed + " instalada";
            };
            notesToggle.Click += (s, e) => { showingInstalled = !showingInstalled; showNotes(); };
            showNotes();
            var actions = new Grid { Width = 340 }; actions.ColumnDefinitions.Add(new ColumnDefinition()); actions.ColumnDefinitions.Add(new ColumnDefinition());
            var check = CreateStyledButton("Buscar actualizaciones", false); check.Visibility = available == null ? Visibility.Visible : Visibility.Collapsed;
            var install = CreateStyledButton("Actualizar ahora", true); install.IsEnabled = available != null; install.Margin = new Thickness(4, 0, 0, 0); install.HorizontalAlignment = HorizontalAlignment.Stretch;
            var close = CreateStyledButton("Más tarde", false); close.Margin = new Thickness(0, 0, 4, 0); close.HorizontalAlignment = HorizontalAlignment.Stretch;
            close.Click += (s, e) => dialog.Close();
            actions.Children.Add(close); Grid.SetColumn(install, 1); actions.Children.Add(install);
            Func<Task> checkForUpdates = async () =>
            {
                if (busy) return;
                busy = true; check.IsEnabled = false; install.IsEnabled = false; available = null;
                progress.Visibility = Visibility.Visible; progress.IsIndeterminate = MotionAllowed;
                status.Text = "Comprobando firma y versión…";
                try
                {
                    OtaProtocol.Https(manifestUrl);
                    available = await FetchSignedReleaseAsync(manifestUrl, OtaInstaller.NewStage(), cancellation);
                    bool newer = IsNewerVersion(available.Version, installed);
                    showingInstalled = false; showNotes();
                    status.Text = newer ? "✓  Firma verificada · versión " + available.Version + " disponible" : "Ya estás al día: no hay una versión posterior a la instalada.";
                    install.IsEnabled = newer;
                }
                catch (Exception ex) { status.Text = cancellation.IsCancellationRequested ? "Comprobación cancelada." : "No se pudo comprobar: " + ex.Message; }
                finally { busy = false; check.IsEnabled = true; progress.Visibility = Visibility.Collapsed; }
            };
            check.Click += async (s, e) => await checkForUpdates();
            Func<Task> installUpdate = async () =>
            {
                if (busy || available == null) return;
                busy = true; install.IsEnabled = false; check.IsEnabled = false;
                _otaInProgress = true;
                TextBlock toastStatus; ProgressBar toastProgress; Button toastAction;
                var toast = CreateOtaProgress(() => { if (!cancellation.IsCancellationRequested) cancel.Cancel(); }, out toastStatus, out toastProgress, out toastAction);
                dialog.Hide();
                var enabledStates = _rootGrid.Children.OfType<UIElement>().Where(element => element != toast).ToDictionary(element => element, element => element.IsEnabled);
                foreach (var element in enabledStates.Keys) element.IsEnabled = false;
                var focusToast = Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(() => toastAction.Focus()));
                bool helperLaunched = false;
                FileStream stageLock = null;
                try
                {
                    if (OtaProtocol.Elevated())
                        OtaInstaller.EnsureSameInteractiveAccount(_sessionAccount, WindowsIdentity.GetCurrent().Name);
                    OtaInstaller.EnsureTargetWritable(Process.GetCurrentProcess().MainModule.FileName);
                    string stage = OtaInstaller.NewStage();
                    activeStage = stage;
                    stageLock = OtaInstaller.AcquireStageLock(stage);
                    toastStatus.Text = "Verificando la actualización…";
                    var release = await FetchSignedReleaseAsync(manifestUrl, stage, cancellation, true);
                    if (release.Version != available.Version || release.Hash != available.Hash || release.Size != available.Size || !IsNewerVersion(release.Version, installed)) throw new InvalidDataException("La versión publicada cambió; vuelve a comprobarla.");
                    toastProgress.IsIndeterminate = false;
                    await OtaDownload.Fetch(release.Url, Path.Combine(stage, "Blackwall.exe"), 104857600, release.Size, (bytes, total) => Dispatcher.BeginInvoke(new Action(() => { toastProgress.Value = bytes * 100.0 / total; toastStatus.Text = "Descargando · " + (int)(bytes * 100.0 / total) + " %"; })), cancellation);
                    toastStatus.Text = "Verificando el archivo descargado…";
                    OtaProtocol.VerifyBinary(Path.Combine(stage, "Blackwall.exe"), release);
                    while (_pendingTweaks.Count > 0 || _uiActions.Count > 0 || _operations.Any(operation => !operation.Finished))
                    {
                        toastStatus.Text = "Esperando a que terminen las tareas en curso…";
                        cancellation.ThrowIfCancellationRequested();
                        await Task.Delay(200);
                    }
                    toastStatus.Text = "Paquete verificado. Preparando reinicio…";
                    cancellation.ThrowIfCancellationRequested();
                    // Release stage.lock right before handoff so the unelevated helper or worker can acquire it.
                    stageLock.Dispose();
                    stageLock = null;
                    if (OtaProtocol.Elevated())
                    {
                        string token = Guid.NewGuid().ToString("N");
                        string arguments = "--ota-prepared " + OtaInstaller.Quote(stage) + " " + OtaInstaller.Quote(release.Version) + " " + OtaInstaller.Quote(release.Hash) + " " + Process.GetCurrentProcess().Id + " " + token;
                        Program.LaunchUnelevated(Process.GetCurrentProcess().MainModule.FileName, arguments);
                        helperLaunched = true;
                        string ready = Path.Combine(stage, "prepared-ready"), error = Path.Combine(stage, "prepared-error");
                        for (int attempt = 0; attempt < 150; attempt++)
                        {
                            cancellation.ThrowIfCancellationRequested();
                            string preparedError = OtaInstaller.TryReadSignal(error);
                            if (preparedError != null) throw new IOException("El instalador no pudo prepararse: " + preparedError);
                            if (OtaInstaller.TryReadSignal(ready) == token) break;
                            if (attempt == 149) throw new TimeoutException("El instalador no respondió; Blackwall permanece abierto.");
                            await Task.Delay(100);
                        }
                    }
                    else await OtaInstaller.Start(stage);
                    cancellation.ThrowIfCancellationRequested();
                    toastAction.IsEnabled = false;
                    handedOff = true;
                    Application.Current.Shutdown();
                }
                catch (Exception ex)
                {
                    if (stageLock != null) { try { stageLock.Dispose(); } catch { } stageLock = null; }
                    bool wasCancelled = cancellation.IsCancellationRequested;
                    if (activeStage != null)
                    {
                        if (helperLaunched) { try { File.WriteAllText(Path.Combine(activeStage, "cancelled"), "1"); } catch { } }
                        else { try { OtaInstaller.CleanStage(activeStage); activeStage = null; } catch { } }
                    }
                    toastProgress.Visibility = Visibility.Collapsed;
                    toastStatus.Text = wasCancelled ? "Descarga cancelada. La aplicación no se modificó." : "No se pudo actualizar: " + ex.Message;
                    toastAction.Content = wasCancelled ? "Cerrar" : "Reintentar";
                    toastAction.Click += (s, e) => { _rootGrid.Children.Remove(toast); if (!wasCancelled) ShowOtaUpdateDialog(); };
                    dialog.Close();
                }
                finally
                {
                    if (!handedOff) foreach (var entry in enabledStates) entry.Key.IsEnabled = entry.Value;
                    busy = false; _otaInProgress = false; check.IsEnabled = true; install.IsEnabled = available != null && IsNewerVersion(available.Version, installed);
                }
            };
            install.Click += async (s, e) => await installUpdate();
            dialog.Loaded += (s, e) =>
            {
                AnimateEntrance(body, 4, 180);
                if (install.IsEnabled) install.Focus(); else check.Focus();
            };
            var layout = new Grid(); layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); layout.RowDefinitions.Add(new RowDefinition()); layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            layout.Children.Add(heroFrame);
            var notesScroll = new SmoothScrollViewer { ReduceMotion = !MotionAllowed, Background = BgApp, Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled };
            Grid.SetRow(notesScroll, 1); layout.Children.Add(notesScroll);
            var buttonRow = new DockPanel { LastChildFill = false };
            DockPanel.SetDock(actions, Dock.Right); buttonRow.Children.Add(actions);
            DockPanel.SetDock(check, Dock.Left); buttonRow.Children.Add(check);
            var footerStack = new StackPanel();
            footerStack.Children.Add(status); footerStack.Children.Add(progress); footerStack.Children.Add(buttonRow);
            var footer = new Border { Background = BgSidebar, BorderBrush = BorderSubtle, BorderThickness = new Thickness(0, 1, 0, 0), Padding = new Thickness(28, 12, 28, 14), Child = footerStack };
            Grid.SetRow(footer, 2); layout.Children.Add(footer);
            var frame = new Border { Background = BgApp, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(18), Child = layout };
            frame.SetResourceReference(Border.BorderBrushProperty, "MaterialEdge"); dialog.Content = frame;
            return dialog;
        }


        // ====================================================================
        // INFORME DEL EQUIPO: un modelo común (secciones, campos, tablas) y un renderizador por formato
        // ====================================================================
        private class ReportTable
        {
            public string Title;
            public string[] Columns;
            public List<string[]> Rows = new List<string[]>();
        }

        private class ReportSection
        {
            public string Id, Title, Summary;
            public List<KeyValuePair<string, string>> Fields = new List<KeyValuePair<string, string>>();
            public List<ReportTable> Tables = new List<ReportTable>();
            public double? Meter; public string MeterLabel; // optional usage/health bar for the HTML report
            public void Add(string label, string value) { if (!string.IsNullOrWhiteSpace(value)) Fields.Add(new KeyValuePair<string, string>(label, value)); }
        }

        private class HardwareReport
        {
            public string Title, Device, GeneratedAt, ScannedAt, AppVersion;
            public bool Anonymized;
            public List<ReportSection> Sections = new List<ReportSection>();
        }

        private static readonly string[][] ReportFormats =
        {
            new[] { "html", "Informe visual (HTML)", "Índice, tarjetas, tablas y barras. Se abre en el navegador y se imprime o guarda como PDF.", "\uE774" },
            new[] { "md", "Markdown", "Títulos y tablas para pegar en Discord, GitHub o foros.", "\uE8A5" },
            new[] { "txt", "Texto plano", "Columnas alineadas para soporte técnico o el bloc de notas.", "\uE8C4" },
            new[] { "xlsx", "Excel (.xlsx)", "Una hoja por sección, cabeceras con formato y columnas ajustadas.", "\uE80A" },
            new[] { "csv", "CSV para otras herramientas", "Texto separado por punto y coma para importar en bases de datos o scripts.", "\uE9F9" },
            new[] { "json", "Datos estructurados (JSON)", "Secciones con campos y tablas, indentado, para herramientas.", "\uE943" }
        };

        private string MaskSerial(string value, bool anonymize)
        {
            if (!anonymize || string.IsNullOrWhiteSpace(value)) return value;
            string clean = value.Trim();
            return clean.Length <= 4 ? "••••" : "••••" + clean.Substring(clean.Length - 4);
        }

        private string Hidden(string value, bool anonymize) { return anonymize && !string.IsNullOrWhiteSpace(value) ? "Oculto" : value; }

        private static string Unit(string value, string unit) { return string.IsNullOrWhiteSpace(value) ? "" : value + " " + unit; }

        internal static string FormatCpuCacheMb(string kilobytes)
        {
            long value;
            return long.TryParse(kilobytes, out value) && value > 0
                ? (value / 1024m).ToString("0.##", System.Globalization.CultureInfo.GetCultureInfo("es-ES")) + " MB" : "";
        }

        private HardwareReport BuildHardwareReport(bool anonymize)
        {
            var chassis = GetDict(_hardware, "chassis"); var mb = GetDict(_hardware, "motherboard"); var cpu = GetDict(_hardware, "cpu");
            var mem = GetDict(_hardware, "memory"); var bat = GetDict(_hardware, "battery"); var os = GetDict(_hardware, "osNetwork");
            var storage = ConvertToDictList(_hardware.ContainsKey("storage") ? _hardware["storage"] : null);
            var gpus = ConvertToDictList(_hardware.ContainsKey("gpus") ? _hardware["gpus"] : null);
            string device = (GetStr(chassis, "manufacturer") + " " + GetStr(chassis, "model")).Trim();
            var report = new HardwareReport
            {
                Title = "Informe del equipo", Device = device, Anonymized = anonymize,
                GeneratedAt = DateTime.Now.ToString("dd/MM/yyyy HH:mm"), ScannedAt = GetStr(_hardware, "scannedAt"),
                AppVersion = GetStr(_versionInfo, "appVersion")
            };

            double totalDisk = storage.Sum(d => GetDouble(d, "sizeGb")), freeDisk = storage.Sum(d => GetDouble(d, "freeGb"));
            var summary = new ReportSection { Id = "resumen", Title = "Resumen", Summary = "Lo esencial del equipo en una vista." };
            summary.Add("Equipo", device + " · " + GetStr(chassis, "deviceType"));
            summary.Add("Procesador", GetStr(cpu, "name") + " · " + GetStr(cpu, "physicalCores") + " núcleos, " + GetStr(cpu, "logicalThreads") + " hilos");
            summary.Add("Memoria", Unit(GetStr(mem, "totalGb"), "GB") + " " + GetStr(mem, "memoryType") + " a " + Unit(GetStr(mem, "speedMhz"), "MHz"));
            if (storage.Count > 0) summary.Add("Almacenamiento", storage.Count + (storage.Count == 1 ? " unidad · " : " unidades · ") + totalDisk.ToString("0.#") + " GB, " + freeDisk.ToString("0.#") + " GB libres");
            if (gpus.Count > 0) summary.Add("Gráficos", string.Join(" · ", gpus.Select(g => GetStr(g, "name"))));
            if (GetBool(bat, "present")) summary.Add("Batería", "Salud " + GetStr(bat, "healthPercent") + " % · desgaste " + GetStr(bat, "wearLevelPercent") + " %");
            summary.Add("Windows", GetStr(os, "caption") + " " + GetStr(os, "displayVersion") + " (compilación " + GetStr(os, "buildNumber") + ")");
            report.Sections.Add(summary);

            var system = new ReportSection { Id = "equipo", Title = "Equipo y firmware", Summary = "Identidad del equipo, placa base y arranque." };
            system.Add("Fabricante", GetStr(chassis, "manufacturer")); system.Add("Modelo", GetStr(chassis, "model"));
            system.Add("Tipo de chasis", GetStr(chassis, "deviceType")); system.Add("SKU", GetStr(chassis, "sku"));
            system.Add("Número de serie", MaskSerial(GetStr(chassis, "serialNumber"), anonymize)); system.Add("UUID SMBIOS", Hidden(GetStr(chassis, "uuid"), anonymize));
            system.Add("Placa base", (GetStr(mb, "manufacturer") + " " + GetStr(mb, "product")).Trim()); system.Add("Serie de la placa", MaskSerial(GetStr(mb, "serialNumber"), anonymize));
            system.Add("BIOS", (GetStr(mb, "biosVendor") + " " + GetStr(mb, "biosVersion")).Trim() + (GetStr(mb, "biosDate").Length > 0 ? " · " + GetStr(mb, "biosDate") : ""));
            system.Add("Modo de arranque", GetStr(mb, "bootMode")); system.Add("Secure Boot", GetStr(mb, "secureBoot")); system.Add("Certificados Secure Boot 2023", GetStr(mb, "secureBootCerts")); system.Add("TPM", GetStr(mb, "tpmVersion"));
            report.Sections.Add(system);

            var processor = new ReportSection { Id = "procesador", Title = "Procesador", Summary = GetStr(cpu, "name") };
            processor.Add("Modelo", GetStr(cpu, "name")); processor.Add("Arquitectura", GetStr(cpu, "architecture")); processor.Add("Socket", GetStr(cpu, "socket"));
            processor.Add("Núcleos e hilos", GetStr(cpu, "physicalCores") + " núcleos, " + GetStr(cpu, "logicalThreads") + " hilos"); // "6 / 12" becomes a date in Excel
            processor.Add("Frecuencia base / actual", Unit(GetStr(cpu, "baseClockMhz"), "MHz") + " / " + Unit(GetStr(cpu, "currentClockMhz"), "MHz"));
            processor.Add("Caché L2 / L3", FormatCpuCacheMb(GetStr(cpu, "l2CacheKb")) + " / " + FormatCpuCacheMb(GetStr(cpu, "l3CacheKb")));
            processor.Add("Virtualización", GetBool(cpu, "virtualizationEnabled") ? "Activada" : "Desactivada");
            int cpuLoadReport = cpu.ContainsKey("loadPercent") ? GetInt(cpu, "loadPercent") : -1;
            processor.Add("Carga al escanear", cpuLoadReport >= 0 ? Unit(Convert.ToString(cpuLoadReport), "%") : "Sin informar");
            report.Sections.Add(processor);

            var memory = new ReportSection { Id = "memoria", Title = "Memoria", Summary = Unit(GetStr(mem, "totalGb"), "GB") + " " + GetStr(mem, "memoryType"), Meter = GetDouble(mem, "usagePercent"), MeterLabel = "En uso" };
            memory.Add("Total", Unit(GetStr(mem, "totalGb"), "GB")); memory.Add("En uso / disponible", Unit(GetStr(mem, "usedGb"), "GB") + " / " + Unit(GetStr(mem, "availableGb"), "GB"));
            memory.Add("Uso", Unit(GetStr(mem, "usagePercent"), "%")); memory.Add("Tipo y velocidad", GetStr(mem, "memoryType") + " · " + Unit(GetStr(mem, "speedMhz"), "MHz"));
            memory.Add("Canales", GetStr(mem, "channelMode")); memory.Add("Ranuras ocupadas", GetStr(mem, "occupiedSlots") + " de " + GetStr(mem, "totalSlots"));
            var slots = new ReportTable { Title = "Ranuras de memoria", Columns = new[] { "Ranura", "Banco", "Estado", "Capacidad", "Velocidad", "Fabricante", "Nº de parte", "Serie", "Voltaje" } };
            foreach (var s in ConvertToDictList(mem.ContainsKey("slots") ? mem["slots"] : null))
            {
                bool used = GetBool(s, "occupied");
                double slotGb = GetDouble(s, "capacityGb");
                int mv = GetInt(s, "voltageMv");
                slots.Rows.Add(new[] { GetStr(s, "slotName"), GetStr(s, "bankLabel"), used ? "Ocupada" : "Libre", used && slotGb > 0 ? Unit(GetStr(s, "capacityGb"), "GB") : "—", used ? Unit(GetStr(s, "speedMhz"), "MHz") : "—",
                    used ? GetStr(s, "manufacturer") : "—", used ? GetStr(s, "partNumber").Trim() : "—", used ? MaskSerial(GetStr(s, "serialNumber"), anonymize) : "—", used ? (mv > 0 ? mv + " mV" : "Sin informar") : "—" });
            }
            if (slots.Rows.Count > 0) memory.Tables.Add(slots);
            report.Sections.Add(memory);

            var disks = new ReportSection { Id = "almacenamiento", Title = "Almacenamiento", Summary = totalDisk.ToString("0.#") + " GB en total", Meter = totalDisk > 0 ? (totalDisk - freeDisk) * 100 / totalDisk : (double?)null, MeterLabel = "Ocupado" };
            var diskTable = new ReportTable { Title = "Unidades", Columns = new[] { "Unidad", "Tipo", "Bus", "Partición", "Capacidad", "Libre", "Uso", "Salud", "Serie" } };
            foreach (var d in storage)
            {
                double size = GetDouble(d, "sizeGb"), free = GetDouble(d, "freeGb");
                diskTable.Rows.Add(new[] { GetStr(d, "friendlyName"), GetStr(d, "mediaType"), GetStr(d, "busType"), GetStr(d, "partitionStyle"), Unit(GetStr(d, "sizeGb"), "GB"), Unit(GetStr(d, "freeGb"), "GB"),
                    size > 0 ? ((size - free) * 100 / size).ToString("0") + " %" : "—", GetStr(d, "healthStatus"), MaskSerial(GetStr(d, "serialNumber"), anonymize) });
            }
            if (diskTable.Rows.Count > 0) disks.Tables.Add(diskTable);
            report.Sections.Add(disks);

            var graphics = new ReportSection { Id = "graficos", Title = "Gráficos", Summary = gpus.Count == 1 ? GetStr(gpus[0], "name") : gpus.Count + " adaptadores" };
            var gpuTable = new ReportTable { Title = "Adaptadores gráficos", Columns = new[] { "GPU", "Fabricante", "Tipo", "VRAM", "Driver", "Proveedor del driver", "Fecha del driver", "Resolución", "Frecuencia" } };
            Func<object, string, string> measured = (value, unit) => value is double || value is int ? Convert.ToString(value, System.Globalization.CultureInfo.CurrentCulture) + " " + unit : Convert.ToString(value);
            foreach (var g in gpus) gpuTable.Rows.Add(new[] { GetStr(g, "name"), GetStr(g, "vendor"), GetStr(g, "kindLabel"), measured(g.ContainsKey("vramGb") ? g["vramGb"] : "", "GB"), GetStr(g, "driverVersion") + (GetStr(g, "nvidiaDriver").Length > 0 ? " (NVIDIA " + GetStr(g, "nvidiaDriver") + ")" : ""), GetStr(g, "driverProvider"), GetStr(g, "driverDate"), GetStr(g, "resolution"), measured(g.ContainsKey("refreshRateHz") ? g["refreshRateHz"] : "", "Hz") });
            if (gpuTable.Rows.Count > 0) graphics.Tables.Add(gpuTable);
            report.Sections.Add(graphics);

            if (GetBool(bat, "present"))
            {
                var battery = new ReportSection { Id = "bateria", Title = "Batería", Summary = "Salud " + GetStr(bat, "healthPercent") + " %", Meter = GetDouble(bat, "healthPercent"), MeterLabel = "Salud" };
                battery.Add("Estado", GetStr(bat, "status")); battery.Add("Carga", Unit(GetStr(bat, "chargePercent"), "%"));
                battery.Add("Capacidad de diseño", Unit(GetStr(bat, "designedCapacityMwh"), "mWh")); battery.Add("Capacidad actual", Unit(GetStr(bat, "fullChargedCapacityMwh"), "mWh"));
                battery.Add("Salud / desgaste", Unit(GetStr(bat, "healthPercent"), "%") + " / " + Unit(GetStr(bat, "wearLevelPercent"), "%"));
                battery.Add("Química", GetStr(bat, "chemistry")); battery.Add("Consumo al escanear", Unit(GetStr(bat, "dischargeRateMw"), "mW"));
                report.Sections.Add(battery);
            }

            var windows = new ReportSection { Id = "windows", Title = "Windows y red", Summary = GetStr(os, "caption") };
            windows.Add("Edición", GetStr(os, "caption")); windows.Add("Versión / compilación", GetStr(os, "displayVersion") + " · " + GetStr(os, "buildNumber"));
            windows.Add("Instalado", GetStr(os, "installDate")); windows.Add("Tiempo encendido", GetStr(os, "uptime"));
            windows.Add("Clave parcial", Hidden(GetStr(os, "partialProductKey"), anonymize));
            var adapters = new ReportTable { Title = "Adaptadores de red activos", Columns = new[] { "Nombre", "Descripción", "MAC", "IPv4", "Velocidad", "Estado" } };
            foreach (var n in ConvertToDictList(os.ContainsKey("adapters") ? os["adapters"] : null))
                adapters.Rows.Add(new[] { GetStr(n, "name"), GetStr(n, "description"), Hidden(GetStr(n, "macAddress"), anonymize), Hidden(GetStr(n, "ipv4"), anonymize), GetStr(n, "linkSpeed"), GetStr(n, "status") });
            if (adapters.Rows.Count > 0) windows.Tables.Add(adapters);
            report.Sections.Add(windows);

            var blackwall = new ReportSection { Id = "blackwall", Title = "Estado de Blackwall", Summary = "Optimizaciones detectadas y recuperación." };
            blackwall.Add("Versión de Blackwall", report.AppVersion);
            if (_loadedModules.Contains("tweaks"))
            {
                var active = _tweaks.Where(t => _tweakStates.ContainsKey(GetStr(t, "id")) && _tweakStates[GetStr(t, "id")]).ToList();
                blackwall.Add("Optimizaciones activas", active.Count + " de " + _tweaks.Count);
                var table = new ReportTable { Title = "Optimizaciones detectadas como activas", Columns = new[] { "Optimización", "Categoría", "Riesgo" } };
                foreach (var t in active) table.Rows.Add(new[] { GetStr(t, "shortTitle"), GetStr(t, "subcategory"), GetStr(t, "riskLevel") == "high" ? "Alto" : GetStr(t, "riskLevel") == "medium" ? "Precaución" : "Bajo" });
                if (table.Rows.Count > 0) blackwall.Tables.Add(table);
            }
            else blackwall.Add("Optimizaciones activas", "Sin consultar (abre WinUtil o Ceito para revisarlas)");
            blackwall.Add("Puntos de restauración", _loadedModules.Contains("safety") ? _restorePoints.Count.ToString() : "Sin consultar");
            string rpReport = _restorePointRecord == null ? "Sin punto verificado"
                : _restorePointStatus == "deleted" ? "Eliminado (" + RestorePointSummary() + ")"
                : RestorePointSummary();
            blackwall.Add("Punto de restauración verificado", rpReport);
            blackwall.Add("Cambios que se pueden revertir", _changes.Count.ToString());
            report.Sections.Add(blackwall);
            return report;
        }

        private double GetDouble(Dictionary<string, object> d, string key)
        {
            double value;
            return d != null && d.ContainsKey(key) && d[key] != null && double.TryParse(Convert.ToString(d[key]), out value) ? value : 0;
        }

        // Escapes only markup characters; accents stay readable in the UTF-8 file (WebUtility turns them into &#225;).
        private static string Html(string value)
        {
            return (value ?? "").Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;").Replace("'", "&#39;");
        }

        private string RenderReportHtml(HardwareReport r)
        {
            var b = new StringBuilder();
            b.Append("<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
            b.Append("<title>").Append(Html(r.Title + " · " + r.Device)).Append("</title><style>");
            b.Append(":root{--bg:#0d1016;--surface:#161b23;--raised:#1d232d;--line:#2a313c;--text:#e8ebf0;--muted:#9aa3b1;--accent:#ff6b67;--ok:#5fd3a3;--warn:#f0b35a;}");
            b.Append("@media (prefers-color-scheme:light){:root{--bg:#d1d6de;--surface:#e3e6eb;--raised:#dadfe6;--line:#bcc6d3;--text:#24303e;--muted:#465464;--accent:#873a36;--ok:#1f7a50;--warn:#8a5a10;}}");
            b.Append("*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 'Segoe UI Variable','Segoe UI',system-ui,sans-serif}");
            b.Append(".wrap{max-width:1080px;margin:0 auto;padding:40px 24px 64px}header{border-bottom:1px solid var(--line);padding-bottom:24px;margin-bottom:28px}");
            b.Append(".brand{color:var(--accent);font-weight:700;letter-spacing:.12em;font-size:12px;text-transform:uppercase}h1{font-size:30px;margin:6px 0 4px;font-weight:600}");
            b.Append(".meta{color:var(--muted);font-size:13px}.privacy{display:inline-block;margin-top:12px;padding:4px 10px;border-radius:999px;background:var(--raised);border:1px solid var(--line);font-size:12px;color:var(--muted)}");
            b.Append("nav{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 28px}nav a{color:var(--text);text-decoration:none;font-size:13px;padding:6px 12px;border:1px solid var(--line);border-radius:999px;background:var(--surface)}nav a:hover{border-color:var(--accent)}");
            b.Append(".tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-bottom:28px}.tile{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:14px 16px}");
            b.Append(".tile .k{color:var(--muted);font-size:12px}.tile .v{font-size:14.5px;font-weight:600;margin-top:4px}");
            b.Append("section{background:var(--surface);border:1px solid var(--line);border-radius:16px;padding:22px 24px;margin-bottom:18px;break-inside:avoid}");
            b.Append("section h2{font-size:18px;margin:0;font-weight:600}section .sub{color:var(--muted);font-size:13px;margin:2px 0 16px}");
            b.Append("dl{display:grid;grid-template-columns:minmax(160px,240px) 1fr;gap:8px 18px;margin:0}dt{color:var(--muted)}dd{margin:0;font-weight:500;word-break:break-word}");
            b.Append(".meter{margin:4px 0 18px}.meter .bar{height:8px;border-radius:999px;background:var(--raised);overflow:hidden;border:1px solid var(--line)}.meter .fill{height:100%;background:var(--accent)}.meter .lbl{font-size:12px;color:var(--muted);margin-bottom:6px}");
            b.Append("h3{font-size:14px;margin:22px 0 10px;font-weight:600}.table{overflow-x:auto;border:1px solid var(--line);border-radius:12px}table{border-collapse:collapse;width:100%;font-size:13px}");
            b.Append("th{text-align:left;font-weight:600;color:var(--muted);background:var(--raised);padding:9px 12px;white-space:nowrap}td{padding:9px 12px;border-top:1px solid var(--line);white-space:nowrap}");
            b.Append(".kicker{font-size:13px;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.08em;margin:0 0 10px}");
            b.Append("footer{color:var(--muted);font-size:12px;margin-top:28px;text-align:center}");
            b.Append("@media print{:root{--bg:#fff;--surface:#fff;--raised:#f2f3f5;--line:#cfd4da;--text:#111;--muted:#555;--accent:#a0302c}nav{display:none}.wrap{padding:0}section{border-radius:0}}");
            b.Append("</style></head><body><div class=\"wrap\"><header><div class=\"brand\">Blackwall · Informe del equipo</div>");
            b.Append("<h1>").Append(Html(r.Device)).Append("</h1><div class=\"meta\">Generado el ").Append(Html(r.GeneratedAt)).Append(" · escaneo ").Append(Html(r.ScannedAt)).Append(" · Blackwall ").Append(Html(r.AppVersion)).Append("</div>");
            b.Append("<div class=\"privacy\">").Append(r.Anonymized ? "Datos identificativos ocultos (series, UUID, MAC, IP y clave)" : "Incluye números de serie, MAC e IP: compártelo solo con quien confíes").Append("</div></header><nav>");
            foreach (var s in r.Sections.Skip(1)) b.Append("<a href=\"#").Append(s.Id).Append("\">").Append(Html(s.Title)).Append("</a>");
            b.Append("</nav><h2 class=\"kicker\">").Append(Html(r.Sections[0].Title)).Append("</h2><div class=\"tiles\">");
            foreach (var f in r.Sections[0].Fields) b.Append("<div class=\"tile\"><div class=\"k\">").Append(Html(f.Key)).Append("</div><div class=\"v\">").Append(Html(f.Value)).Append("</div></div>");
            b.Append("</div>");
            foreach (var s in r.Sections.Skip(1))
            {
                b.Append("<section id=\"").Append(s.Id).Append("\"><h2>").Append(Html(s.Title)).Append("</h2><div class=\"sub\">").Append(Html(s.Summary)).Append("</div>");
                if (s.Meter.HasValue)
                {
                    double pct = Math.Max(0, Math.Min(100, s.Meter.Value));
                    b.Append("<div class=\"meter\"><div class=\"lbl\">").Append(Html(s.MeterLabel)).Append(": ").Append(pct.ToString("0")).Append(" %</div><div class=\"bar\"><div class=\"fill\" style=\"width:")
                        .Append(pct.ToString("0.#", System.Globalization.CultureInfo.InvariantCulture)).Append("%\"></div></div></div>");
                }
                if (s.Fields.Count > 0) { b.Append("<dl>"); foreach (var f in s.Fields) b.Append("<dt>").Append(Html(f.Key)).Append("</dt><dd>").Append(Html(f.Value)).Append("</dd>"); b.Append("</dl>"); }
                foreach (var t in s.Tables)
                {
                    b.Append("<h3>").Append(Html(t.Title)).Append("</h3><div class=\"table\"><table><thead><tr>");
                    foreach (var c in t.Columns) b.Append("<th>").Append(Html(c)).Append("</th>");
                    b.Append("</tr></thead><tbody>");
                    foreach (var row in t.Rows) { b.Append("<tr>"); foreach (var cell in row) b.Append("<td>").Append(Html(cell)).Append("</td>"); b.Append("</tr>"); }
                    b.Append("</tbody></table></div>");
                }
                b.Append("</section>");
            }
            b.Append("<footer>Generado con Blackwall · Captura puntual del equipo, sin telemetría.</footer></div></body></html>");
            return b.ToString();
        }

        private static string MdCell(string value) { return (value ?? "").Replace("|", "\\|").Replace("\r", " ").Replace("\n", " "); }

        private string RenderReportMarkdown(HardwareReport r)
        {
            var b = new StringBuilder();
            b.AppendLine("# " + r.Title + ": " + r.Device).AppendLine();
            b.AppendLine("> Generado el " + r.GeneratedAt + " · escaneo " + r.ScannedAt + " · Blackwall " + r.AppVersion + "  ");
            b.AppendLine("> " + (r.Anonymized ? "Datos identificativos ocultos." : "Incluye números de serie, MAC e IP.")).AppendLine();
            b.AppendLine("**Contenido:** " + string.Join(" · ", r.Sections.Select(s => s.Title))).AppendLine();
            foreach (var s in r.Sections)
            {
                b.AppendLine("## " + s.Title).AppendLine();
                if (!string.IsNullOrEmpty(s.Summary)) b.AppendLine("_" + s.Summary + "_").AppendLine();
                if (s.Fields.Count > 0)
                {
                    b.AppendLine("| Propiedad | Valor |").AppendLine("| --- | --- |");
                    foreach (var f in s.Fields) b.AppendLine("| " + MdCell(f.Key) + " | " + MdCell(f.Value) + " |");
                    b.AppendLine();
                }
                foreach (var t in s.Tables)
                {
                    b.AppendLine("### " + t.Title).AppendLine();
                    b.AppendLine("| " + string.Join(" | ", t.Columns.Select(MdCell)) + " |");
                    b.AppendLine("|" + string.Concat(t.Columns.Select(c => " --- |")));
                    foreach (var row in t.Rows) b.AppendLine("| " + string.Join(" | ", row.Select(MdCell)) + " |");
                    b.AppendLine();
                }
            }
            return b.ToString();
        }

        private string RenderReportText(HardwareReport r)
        {
            var b = new StringBuilder();
            string rule = new string('=', 78);
            b.AppendLine(rule).AppendLine("  BLACKWALL · " + r.Title.ToUpperInvariant()).AppendLine("  " + r.Device).AppendLine(rule);
            b.AppendLine("  Generado: " + r.GeneratedAt + "   Escaneo: " + r.ScannedAt + "   Versión: " + r.AppVersion);
            b.AppendLine("  " + (r.Anonymized ? "Datos identificativos ocultos." : "Incluye números de serie, MAC e IP.")).AppendLine();
            int n = 1;
            foreach (var s in r.Sections)
            {
                string head = n++ + ". " + s.Title.ToUpperInvariant();
                b.AppendLine(head).AppendLine(new string('-', Math.Max(head.Length, 30)));
                int width = s.Fields.Count == 0 ? 0 : s.Fields.Max(f => f.Key.Length) + 2;
                foreach (var f in s.Fields) b.AppendLine("  " + (f.Key + ":").PadRight(width + 1) + f.Value);
                foreach (var t in s.Tables)
                {
                    b.AppendLine().AppendLine("  " + t.Title);
                    var widths = t.Columns.Select((c, i) => Math.Min(34, Math.Max(c.Length, t.Rows.Count == 0 ? 0 : t.Rows.Max(row => (row[i] ?? "").Length)))).ToArray();
                    Func<string[], string> line = cells => "  " + string.Join("  ", cells.Select((c, i) => { c = c ?? ""; if (c.Length > widths[i]) c = c.Substring(0, widths[i] - 1) + "…"; return c.PadRight(widths[i]); })).TrimEnd();
                    b.AppendLine(line(t.Columns)).AppendLine("  " + string.Join("  ", widths.Select(w => new string('-', w))));
                    foreach (var row in t.Rows) b.AppendLine(line(row));
                }
                b.AppendLine();
            }
            b.AppendLine(rule).AppendLine("  Generado con Blackwall · captura puntual, sin telemetría.");
            return b.ToString();
        }

        private static string CsvCell(string value)
        {
            value = value ?? "";
            return value.IndexOfAny(new[] { ';', '"', '\n', '\r' }) >= 0 ? "\"" + value.Replace("\"", "\"\"") + "\"" : value;
        }

        // Semicolon-separated, UTF-8 with BOM: opens with accents and columns intact in Spanish-locale Excel.
        private string RenderReportCsv(HardwareReport r)
        {
            var b = new StringBuilder();
            b.AppendLine("Sección;Elemento;Propiedad;Valor");
            foreach (var s in r.Sections)
            {
                foreach (var f in s.Fields) b.AppendLine(string.Join(";", new[] { s.Title, "", f.Key, f.Value }.Select(CsvCell)));
                foreach (var t in s.Tables)
                    foreach (var row in t.Rows)
                        for (int i = 1; i < t.Columns.Length; i++) b.AppendLine(string.Join(";", new[] { s.Title, t.Title + ": " + row[0], t.Columns[i], row[i] }.Select(CsvCell)));
            }
            return b.ToString();
        }

        private string RenderReportJson(HardwareReport r)
        {
            var root = new Dictionary<string, object>
            {
                { "informe", new Dictionary<string, object> { { "titulo", r.Title }, { "equipo", r.Device }, { "generado", r.GeneratedAt }, { "escaneo", r.ScannedAt }, { "versionBlackwall", r.AppVersion }, { "datosOcultos", r.Anonymized } } },
                { "secciones", r.Sections.Select(s => new Dictionary<string, object>
                    {
                        { "id", s.Id }, { "titulo", s.Title }, { "resumen", s.Summary },
                        { "campos", s.Fields.ToDictionary(f => f.Key, f => (object)f.Value) },
                        { "tablas", s.Tables.Select(t => new Dictionary<string, object> { { "titulo", t.Title }, { "filas", t.Rows.Select(row => t.Columns.Select((c, i) => new KeyValuePair<string, string>(c, row[i])).ToDictionary(p => p.Key, p => (object)p.Value)).ToList() } }).ToList() }
                    }).ToList() }
            };
            if (!r.Anonymized) root["datosOriginales"] = _hardware;
            return PrettyJson(_json.Serialize(root));
        }

        // JavaScriptSerializer writes one line; indent it (string-aware) so the file is readable.
        private static string PrettyJson(string json)
        {
            var b = new StringBuilder(); int indent = 0; bool quoted = false;
            for (int i = 0; i < json.Length; i++)
            {
                char c = json[i];
                if (c == '"' && (i == 0 || json[i - 1] != '\\' || (i > 1 && json[i - 2] == '\\'))) quoted = !quoted;
                if (quoted) { b.Append(c); continue; }
                if (c == '{' || c == '[') { b.Append(c); if (i + 1 < json.Length && (json[i + 1] == '}' || json[i + 1] == ']')) continue; b.AppendLine().Append(' ', ++indent * 2); }
                else if (c == '}' || c == ']') { if (json[i - 1] != '{' && json[i - 1] != '[') b.AppendLine().Append(' ', --indent * 2); b.Append(c); }
                else if (c == ',') b.Append(c).AppendLine().Append(' ', indent * 2);
                else if (c == ':') b.Append(": ");
                else b.Append(c);
            }
            return b.ToString();
        }

        // Real Excel workbook built with System.IO.Packaging (WindowsBase, already referenced): one sheet per section,
        // styled headers, fitted column widths and every value stored as text so Excel never turns "6 / 12" into a date.
        private const string SheetNs = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        private const string RelNs = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

        private static string Xml(string value)
        {
            var b = new StringBuilder();
            foreach (char c in value ?? "")
            {
                if (c == '&') b.Append("&amp;"); else if (c == '<') b.Append("&lt;"); else if (c == '>') b.Append("&gt;"); else if (c == '"') b.Append("&quot;");
                else if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') continue; // invalid in XML
                else b.Append(c);
            }
            return b.ToString();
        }

        private static string ColumnName(int index) { string name = ""; for (index++; index > 0; index = (index - 1) / 26) name = (char)('A' + (index - 1) % 26) + name; return name; }

        private static string SheetName(string title, HashSet<string> used)
        {
            string name = Regex.Replace(title ?? "Hoja", @"[\[\]\*\?/\\:]", " ").Trim();
            if (name.Length > 31) name = name.Substring(0, 31);
            string unique = name; for (int i = 2; !used.Add(unique); i++) unique = name.Substring(0, Math.Min(name.Length, 28)) + " " + i;
            return unique;
        }

        // Styles: 0 normal · 1 title · 2 header · 3 muted note · 4 bold label · 5 wrapped value
        private const string XlsxStyles = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><styleSheet xmlns=\"" + SheetNs + "\">"
            + "<fonts count=\"5\"><font><sz val=\"11\"/><name val=\"Calibri\"/></font><font><b/><sz val=\"16\"/><color rgb=\"FF8A2B2B\"/><name val=\"Calibri\"/></font>"
            + "<font><b/><sz val=\"11\"/><color rgb=\"FFFFFFFF\"/><name val=\"Calibri\"/></font><font><i/><sz val=\"10\"/><color rgb=\"FF5A6472\"/><name val=\"Calibri\"/></font><font><b/><sz val=\"12\"/><name val=\"Calibri\"/></font></fonts>"
            + "<fills count=\"4\"><fill><patternFill patternType=\"none\"/></fill><fill><patternFill patternType=\"gray125\"/></fill>"
            + "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FF2B313C\"/><bgColor indexed=\"64\"/></patternFill></fill>"
            + "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FFF2F3F5\"/><bgColor indexed=\"64\"/></patternFill></fill></fills>"
            + "<borders count=\"2\"><border><left/><right/><top/><bottom/><diagonal/></border><border><left/><right/><top/><bottom style=\"thin\"><color rgb=\"FFD0D5DC\"/></bottom><diagonal/></border></borders>"
            + "<cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs>"
            + "<cellXfs count=\"6\"><xf numFmtId=\"49\" fontId=\"0\" fillId=\"0\" borderId=\"1\" xfId=\"0\" applyNumberFormat=\"1\" applyBorder=\"1\"><alignment vertical=\"top\"/></xf>"
            + "<xf numFmtId=\"49\" fontId=\"1\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyFont=\"1\"/>"
            + "<xf numFmtId=\"49\" fontId=\"2\" fillId=\"2\" borderId=\"0\" xfId=\"0\" applyFont=\"1\" applyFill=\"1\"><alignment vertical=\"center\"/></xf>"
            + "<xf numFmtId=\"49\" fontId=\"3\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyFont=\"1\"/>"
            + "<xf numFmtId=\"49\" fontId=\"4\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyFont=\"1\"/>"
            + "<xf numFmtId=\"49\" fontId=\"0\" fillId=\"3\" borderId=\"1\" xfId=\"0\" applyFill=\"1\" applyBorder=\"1\"><alignment vertical=\"top\" wrapText=\"1\"/></xf></cellXfs>"
            + "<cellStyles count=\"1\"><cellStyle name=\"Normal\" xfId=\"0\" builtinId=\"0\"/></cellStyles></styleSheet>";

        private static string WorksheetXml(List<KeyValuePair<int, string[]>> rows)
        {
            int columns = rows.Count == 0 ? 1 : rows.Max(r => r.Value.Length);
            var widths = new double[columns];
            foreach (var row in rows)
                if (row.Key != 1 && row.Key != 3) // titles and notes may overflow; they do not size the columns
                    for (int c = 0; c < row.Value.Length; c++) widths[c] = Math.Max(widths[c], Math.Min(70, (row.Value[c] ?? "").Length * 1.1 + 3));
            var b = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><worksheet xmlns=\"" + SheetNs + "\">");
            b.Append("<sheetViews><sheetView workbookViewId=\"0\" showGridLines=\"0\"/></sheetViews><sheetFormatPr defaultRowHeight=\"16\"/><cols>");
            for (int c = 0; c < columns; c++) b.Append("<col min=\"" + (c + 1) + "\" max=\"" + (c + 1) + "\" width=\"" + Math.Max(12, widths[c]).ToString("0.#", System.Globalization.CultureInfo.InvariantCulture) + "\" customWidth=\"1\"/>");
            b.Append("</cols><sheetData>");
            for (int r = 0; r < rows.Count; r++)
            {
                var row = rows[r];
                b.Append("<row r=\"" + (r + 1) + "\"" + (row.Key == 1 ? " ht=\"24\" customHeight=\"1\"" : row.Key == 2 ? " ht=\"20\" customHeight=\"1\"" : "") + ">");
                for (int c = 0; c < row.Value.Length; c++)
                {
                    if (row.Value[c] == null) continue;
                    b.Append("<c r=\"" + ColumnName(c) + (r + 1) + "\" t=\"inlineStr\" s=\"" + row.Key + "\"><is><t xml:space=\"preserve\">" + Xml(row.Value[c]) + "</t></is></c>");
                }
                b.Append("</row>");
            }
            b.Append("</sheetData><pageMargins left=\"0.5\" right=\"0.5\" top=\"0.6\" bottom=\"0.6\" header=\"0.3\" footer=\"0.3\"/></worksheet>");
            return b.ToString();
        }

        private static List<KeyValuePair<int, string[]>> SheetRows(ReportSection section, HardwareReport report, bool first)
        {
            var rows = new List<KeyValuePair<int, string[]>>();
            Action<int, string[]> add = (style, cells) => rows.Add(new KeyValuePair<int, string[]>(style, cells));
            add(1, new[] { first ? "Blackwall · " + report.Title + ": " + report.Device : section.Title });
            if (first)
            {
                add(3, new[] { "Generado el " + report.GeneratedAt + " · escaneo " + report.ScannedAt + " · Blackwall " + report.AppVersion });
                add(3, new[] { report.Anonymized ? "Datos identificativos ocultos (series, UUID, MAC, IP y clave)." : "Incluye números de serie, MAC e IP: compártelo solo con quien confíes." });
            }
            else if (!string.IsNullOrEmpty(section.Summary)) add(3, new[] { section.Summary });
            if (section.Fields.Count > 0)
            {
                add(0, new string[0]);
                add(2, new[] { "Propiedad", "Valor" });
                foreach (var f in section.Fields) add(5, new[] { f.Key, f.Value });
            }
            foreach (var t in section.Tables)
            {
                add(0, new string[0]);
                add(4, new[] { t.Title });
                add(2, t.Columns);
                foreach (var row in t.Rows) add(0, row);
            }
            return rows;
        }

        internal byte[] RenderHardwareReportXlsx(bool anonymize)
        {
            var report = BuildHardwareReport(anonymize);
            using (var memory = new MemoryStream())
            {
                using (var package = System.IO.Packaging.Package.Open(memory, FileMode.Create))
                {
                    Func<string, string, string, System.IO.Packaging.PackagePart> part = (uri, type, content) =>
                    {
                        var created = package.CreatePart(new Uri(uri, UriKind.Relative), type, System.IO.Packaging.CompressionOption.Normal);
                        using (var writer = new StreamWriter(created.GetStream(), new UTF8Encoding(false))) writer.Write(content);
                        return created;
                    };
                    var used = new HashSet<string>();
                    var sheets = new StringBuilder();
                    var workbookRels = new List<KeyValuePair<string, string>>();
                    for (int i = 0; i < report.Sections.Count; i++)
                    {
                        var section = report.Sections[i];
                        part("/xl/worksheets/sheet" + (i + 1) + ".xml", "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml", WorksheetXml(SheetRows(section, report, i == 0)));
                        sheets.Append("<sheet name=\"" + Xml(SheetName(section.Title, used)) + "\" sheetId=\"" + (i + 1) + "\" r:id=\"rId" + (i + 1) + "\"/>");
                        workbookRels.Add(new KeyValuePair<string, string>("rId" + (i + 1), "worksheets/sheet" + (i + 1) + ".xml"));
                    }
                    var workbook = part("/xl/workbook.xml", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
                        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><workbook xmlns=\"" + SheetNs + "\" xmlns:r=\"" + RelNs + "\"><sheets>" + sheets + "</sheets></workbook>");
                    part("/xl/styles.xml", "application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml", XlsxStyles);
                    foreach (var rel in workbookRels) workbook.CreateRelationship(new Uri(rel.Value, UriKind.Relative), System.IO.Packaging.TargetMode.Internal, RelNs + "/worksheet", rel.Key);
                    workbook.CreateRelationship(new Uri("styles.xml", UriKind.Relative), System.IO.Packaging.TargetMode.Internal, RelNs + "/styles", "rIdStyles");
                    package.CreateRelationship(new Uri("/xl/workbook.xml", UriKind.Relative), System.IO.Packaging.TargetMode.Internal, RelNs + "/officeDocument", "rId1");
                }
                return memory.ToArray();
            }
        }

        internal string RenderHardwareReport(string format, bool anonymize)
        {
            var report = BuildHardwareReport(anonymize);
            switch (format)
            {
                case "html": return RenderReportHtml(report);
                case "md": return RenderReportMarkdown(report);
                case "txt": return RenderReportText(report);
                case "csv": return RenderReportCsv(report);
                default: return RenderReportJson(report);
            }
        }

        private void ExportReport(string format, bool anonymize)
        {
            if (_hardware == null) return;
            var chassis = GetDict(_hardware, "chassis");
            string device = Regex.Replace((GetStr(chassis, "manufacturer") + "-" + GetStr(chassis, "model")).Trim('-'), @"[^\w\-]+", "-");
            var info = ReportFormats.First(f => f[0] == format);
            var sfd = new SaveFileDialog
            {
                FileName = "Blackwall-Informe-" + device + "-" + DateTime.Now.ToString("yyyy-MM-dd") + "." + format,
                Filter = info[1] + " (*." + format + ")|*." + format
            };
            if (sfd.ShowDialog(this) != true) return;
            var activity = BeginOperation("Exportar informe · " + info[1], "Sistema", 0);
            try
            {
                // CSV carries a BOM so Excel detects UTF-8; the rest are plain UTF-8.
                if (format == "xlsx") File.WriteAllBytes(sfd.FileName, RenderHardwareReportXlsx(anonymize));
                else File.WriteAllText(sfd.FileName, RenderHardwareReport(format, anonymize), new UTF8Encoding(format == "csv"));
                CompleteOperation(activity, true, "Informe guardado en " + sfd.FileName + (anonymize ? " (datos identificativos ocultos)" : ""));
                SetStatus("● Informe exportado: " + Path.GetFileName(sfd.FileName), "Exportado");
            }
            catch (Exception ex) { CompleteOperation(activity, false, "No se pudo guardar el informe: " + ex.Message); }
        }

        // Format picker: one flyout with the five formats and the privacy switch, anchored to the export button.
        private Button CreateExportReportButton()
        {
            Button trigger = CreateStyledButton("Exportar informe ▾", true);
            var popup = new Popup { PlacementTarget = trigger, Placement = PlacementMode.Bottom, StaysOpen = false, AllowsTransparency = true, VerticalOffset = 8 };
            var panel = new StackPanel { Width = 380 };
            panel.Children.Add(new TextBlock { Text = "Exportar informe del equipo", Foreground = TextPrimary, FontSize = 14, FontWeight = FontWeights.SemiBold, Margin = new Thickness(6, 2, 6, 10) });
            var anonymize = new CheckBox { Content = "Ocultar datos identificativos (serie, UUID, MAC, IP y clave)", IsChecked = true, Foreground = TextSecondary, FontSize = 12, Margin = new Thickness(6, 8, 6, 2) };
            foreach (var format in ReportFormats)
            {
                string key = format[0];
                var option = new Button { HorizontalContentAlignment = HorizontalAlignment.Stretch, Padding = new Thickness(10, 8, 10, 8), Margin = new Thickness(0, 0, 0, 2), Cursor = Cursors.Hand, Foreground = TextPrimary };
                option.SetResourceReference(FrameworkElement.StyleProperty, "NavButton");
                var row = new DockPanel();
                var icon = new TextBlock { Text = format[3], FontFamily = NavIconFont, FontSize = 18, Foreground = CyberCyanBrush, Width = 30, VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 2, 0, 0) };
                DockPanel.SetDock(icon, Dock.Left); row.Children.Add(icon);
                var text = new StackPanel();
                text.Children.Add(new TextBlock { Text = format[1], FontSize = 13, FontWeight = FontWeights.SemiBold, Foreground = TextPrimary });
                text.Children.Add(new TextBlock { Text = format[2], FontSize = 11.5, Foreground = TextSecondary, TextWrapping = TextWrapping.Wrap });
                row.Children.Add(text);
                option.Content = row;
                System.Windows.Automation.AutomationProperties.SetName(option, "Exportar " + format[1]);
                option.Click += (s, e) => { popup.IsOpen = false; ExportReport(key, anonymize.IsChecked == true); };
                panel.Children.Add(option);
            }
            panel.Children.Add(anonymize);
            var frame = new Border { Background = BgSurface, BorderBrush = BorderSubtle, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(14), Padding = new Thickness(10), Child = panel };
            frame.SetResourceReference(Border.BorderBrushProperty, "MaterialEdge");
            popup.Child = frame;
            trigger.Click += (s, e) => popup.IsOpen = !popup.IsOpen;
            return trigger;
        }

        // ====================================================================
        // HELPERS VISUALES Y DE DATOS
        // ====================================================================
        private Border CreateBanner(string title, string subtitle, UIElement rightAction = null)
        {
            Border banner = CreateCardContainer();
            banner.Padding = new Thickness(22);
            banner.Margin = new Thickness(0, 0, 0, 20);
            var body = new StackPanel();
            body.Children.Add(new TextBlock { Text = title, Foreground = TextPrimary, FontWeight = FontWeights.SemiBold, FontSize = 24, LineHeight = 30, TextWrapping = TextWrapping.Wrap });
            body.Children.Add(new TextBlock { Text = subtitle, Foreground = TextSecondary, FontSize = 13, LineHeight = 20, Margin = new Thickness(0, 8, 0, 0), TextWrapping = TextWrapping.Wrap });
            if (rightAction != null)
            {
                var actions = rightAction as FrameworkElement;
                if (actions != null) { actions.Margin = new Thickness(0, 16, 0, 0); actions.HorizontalAlignment = HorizontalAlignment.Left; }
                body.Children.Add(rightAction);
            }
            banner.Child = body;
            return banner;
        }

        private Border CreateCardContainer()
        {
            Border card = new MaterialCard
            {
                Animate = () => MotionAllowed && !IsScrollActive(),
                Uid = "motion-card",
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(16),
                Padding = new Thickness(18)
            };
            card.SetResourceReference(Border.BackgroundProperty, "MaterialSurface");
            card.SetResourceReference(Border.BorderBrushProperty, "MaterialEdge");
            return card;
        }

        private void CopyHardwareText(string text)
        {
            try { Clipboard.SetText(text); SetStatus("Copiado al portapapeles", "Listo"); }
            catch (Exception ex) { SetStatus("No se pudo copiar", ex.Message); }
        }

        private TextBlock HardwareValue(string value, double size = 12)
        {
            var text = new TextBlock { Text = string.IsNullOrWhiteSpace(value) ? "Sin datos" : value,
                Foreground = size > 12 ? TextPrimary : TextSecondary, FontSize = size,
                FontWeight = size > 12 ? FontWeights.SemiBold : FontWeights.Normal, TextWrapping = TextWrapping.Wrap,
                Cursor = Cursors.Hand, ToolTip = "Clic para copiar", Margin = new Thickness(0, 5, 0, 0) };
            text.MouseLeftButtonUp += (s, e) => CopyHardwareText(text.Text);
            return text;
        }

        private static readonly SolidColorBrush BentoWellDark = CreateFrozenAlphaBrush(144, 9, 11, 16);
        private static readonly SolidColorBrush BentoWellLight = CreateFrozenAlphaBrush(134, 194, 202, 212);
        private static readonly SolidColorBrush MeterTrackDark = CreateFrozenAlphaBrush(216, 28, 34, 45);
        private static readonly SolidColorBrush MeterTrackLight = CreateFrozenAlphaBrush(216, 182, 191, 203);
        private static readonly LinearGradientBrush MeterFillCrimson = CreateHorizontalGradient("#8F1828", "#FF8B80");
        private static readonly LinearGradientBrush MeterFillMint = CreateHorizontalGradient("#1F6E50", "#8BD8B5");
        private static LinearGradientBrush CreateHorizontalGradient(string left, string right)
        {
            var g = new LinearGradientBrush((Color)ColorConverter.ConvertFromString(left), (Color)ColorConverter.ConvertFromString(right), new Point(0, 0.5), new Point(1, 0.5));
            g.Freeze();
            return g;
        }
        private Brush BentoWellBrush() { return _isDark ? BentoWellDark : BentoWellLight; }

        private Border BentoStatChip(string label, string value)
        {
            var stack = new StackPanel();
            stack.Children.Add(new TextBlock { Text = label, FontSize = 10.5, Foreground = TextSecondary, TextTrimming = TextTrimming.CharacterEllipsis });
            stack.Children.Add(new TextBlock { Text = string.IsNullOrWhiteSpace(value) ? "Sin datos" : value, FontSize = 12.5, FontWeight = FontWeights.Bold, Foreground = TextPrimary, Margin = new Thickness(0, 2, 0, 0), TextTrimming = TextTrimming.CharacterEllipsis });
            var chip = new Border
            {
                Child = stack, CornerRadius = new CornerRadius(10), BorderThickness = new Thickness(1),
                Background = BentoWellBrush(), BorderBrush = BorderSubtle,
                Padding = new Thickness(10, 8, 10, 8), Margin = new Thickness(0, 0, 8, 0),
                Cursor = Cursors.Hand, ToolTip = "Clic para copiar: " + (string.IsNullOrWhiteSpace(value) ? label : value)
            };
            chip.MouseLeftButtonUp += (s, e) => CopyHardwareText(string.IsNullOrWhiteSpace(value) ? "" : value);
            return chip;
        }

        private StackPanel BentoMeterBlock(string leftLabel, string rightValue, double fraction, bool mint)
        {
            var wrap = new StackPanel { Margin = new Thickness(0, 2, 0, 2) };
            var top = new DockPanel { Margin = new Thickness(0, 0, 0, 5) };
            var right = new TextBlock { Text = rightValue, Foreground = TextPrimary, FontSize = 11.5, FontWeight = FontWeights.Bold };
            DockPanel.SetDock(right, Dock.Right);
            top.Children.Add(right);
            top.Children.Add(new TextBlock { Text = leftLabel, Foreground = TextSecondary, FontSize = 11.5, TextTrimming = TextTrimming.CharacterEllipsis });
            wrap.Children.Add(top);
            wrap.Children.Add(HardwareMeter(fraction, mint));
            return wrap;
        }

        private Border HardwareMeter(double fraction, bool mint = false)
        {
            fraction = Math.Max(0, Math.Min(1, fraction));
            var trackGrid = new Grid { Height = 7 };
            trackGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(fraction, GridUnitType.Star) });
            trackGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(Math.Max(0.0001, 1 - fraction), GridUnitType.Star) });
            trackGrid.Children.Add(new Border { Background = mint ? MeterFillMint : MeterFillCrimson, CornerRadius = new CornerRadius(3.5) });
            return new Border
            {
                Background = _isDark ? MeterTrackDark : MeterTrackLight,
                BorderBrush = BorderSubtle, BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4), Child = trackGrid
            };
        }

        private Border BentoCard(string title, string badgeText, StackPanel content)
        {
            var card = CreateCardContainer();
            card.Padding = new Thickness(18, 16, 18, 16);
            card.Margin = new Thickness(0, 0, 14, 14);
            var header = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
            if (!string.IsNullOrEmpty(badgeText))
            {
                var badge = CreateBadge(badgeText, "low");
                DockPanel.SetDock(badge, Dock.Right);
                header.Children.Add(badge);
            }
            var labelRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            labelRow.Children.Add(new System.Windows.Shapes.Ellipse { Width = 7, Height = 7, Fill = CyberCyanBrush, Margin = new Thickness(0, 0, 8, 0), VerticalAlignment = VerticalAlignment.Center });
            labelRow.Children.Add(new TextBlock { Text = title.ToUpperInvariant(), Foreground = TextSecondary, FontWeight = FontWeights.Bold, FontSize = 11.2, VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap });
            header.Children.Add(labelRow);
            content.Children.Add(header);
            card.Child = content;
            return card;
        }

        private UIElement CreateKvCard(string title, string badgeText, string[,] rows)
        {
            var stack = new StackPanel();
            var card = BentoCard(title, badgeText, stack);
            for (int i = 0; i < rows.GetLength(0); i++)
            {
                var row = new Grid { Margin = new Thickness(0, 6, 0, 0) };
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(38, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(62, GridUnitType.Star) });
                row.Children.Add(new TextBlock { Text = rows[i, 0], Foreground = TextSecondary, FontSize = 11.5,
                    TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center });
                var value = HardwareValue(rows[i, 1], 12.5);
                value.TextAlignment = TextAlignment.Right;
                value.Margin = new Thickness(6, 0, 0, 0);
                Grid.SetColumn(value, 1);
                row.Children.Add(value);
                stack.Children.Add(row);
            }
            return card;
        }

        private Border CreateBadge(string text, string level)
        {
            SolidColorBrush bg = level == "high" ? RiskHighBg : level == "medium" ? RiskMedBg : RiskLowBg;
            SolidColorBrush fg = level == "high" ? RiskHighText : level == "medium" ? RiskMedText : RiskLowText;
            return new Border
            {
                Background = bg,
                CornerRadius = new CornerRadius(6),
                BorderBrush = fg,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(8, 4, 8, 4),
                VerticalAlignment = VerticalAlignment.Center,
                ToolTip = text,
                MaxWidth = 160,
                Child = new TextBlock { Text = text, Foreground = fg, FontFamily = FontFamily, FontSize = 10, FontWeight = FontWeights.Bold, TextTrimming = TextTrimming.CharacterEllipsis }
            };
        }

        private Button CreateStyledButton(string text, bool primary)
        {
            Button btn = new Button
            {
                Content = text,
                Foreground = primary ? SilverButtonText : TextPrimary,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(14, 8, 14, 8),
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                Cursor = Cursors.Hand
            };
            btn.SetResourceReference(Control.BackgroundProperty, primary ? "MaterialSilver" : "MaterialButtonSurface");
            btn.SetResourceReference(Control.BorderBrushProperty, "MaterialEdge");

            btn.PreviewMouseLeftButtonDown += (s, e) =>
            {
                if (!MotionAllowed) return;
                PlayButtonSheen(btn);
                var pressScale = btn.RenderTransform as ScaleTransform;
                if (pressScale == null || pressScale.IsFrozen)
                {
                    btn.RenderTransformOrigin = new Point(.5, .5);
                    btn.RenderTransform = pressScale = new ScaleTransform();
                }
                pressScale.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(1, 0.97, TimeSpan.FromMilliseconds(90)) { AutoReverse = true, FillBehavior = FillBehavior.Stop });
                pressScale.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(1, 0.97, TimeSpan.FromMilliseconds(90)) { AutoReverse = true, FillBehavior = FillBehavior.Stop });
            };
            return btn;
        }

        private void StyleDashboardButtonEdge(Button button)
        {
            button.BorderThickness = new Thickness(2.5);
            button.SetResourceReference(Control.BorderBrushProperty, "DashboardButtonEdge");
            button.SetResourceReference(Control.BackgroundProperty, "DashboardButtonSurface");
            button.Foreground = TextPrimary;
        }

        private async Task RunUiActionAsync(string key, Button button, Func<Task> action)
        {
            if (!_uiActions.Add(key)) return;
            button.IsEnabled = false;
            object label = button.Content;
            button.Content = "En curso…";
            try { await action(); }
            catch (Exception ex) { SetStatus("No se completó: " + ex.Message, "Consulta la consola"); AppendLog(ex.Message, "ERROR"); }
            finally
            {
                _cachedPages.Clear();
                _uiActions.Remove(key);
                if (button == _winutilApplySelectedBtn || button == _winutilRevertSelectedBtn)
                    UpdateWinUtilActionBar();
                else { button.IsEnabled = true; button.Content = label; }
            }
        }

        // Legacy tags → level and source, so existing AppendLog(msg, TAG) calls keep working unchanged.
        private static readonly Dictionary<string, string[]> LogTags = new Dictionary<string, string[]>
        {
            { "ERROR", new[] { "error", "Sistema" } }, { "WARN", new[] { "warn", "Sistema" } },
            { "TWEAK", new[] { "info", "Optimización" } }, { "PACK", new[] { "info", "Optimización" } },
            { "INSTALL", new[] { "info", "Instalación" } }, { "WINGET", new[] { "info", "Instalación" } }, { "DOWNLOAD", new[] { "info", "Instalación" } },
            { "FALLBACK", new[] { "warn", "Instalación" } }, { "SUCCESS", new[] { "success", "Instalación" } },
            { "SAFETY", new[] { "info", "Seguridad" } }, { "BACKUP", new[] { "info", "Seguridad" } },
            { "OTA", new[] { "info", "Actualizaciones" } }, { "KILL", new[] { "info", "Procesos" } }
        };

        private void AppendLog(string msg, string tag)
        {
            string[] map;
            if (!LogTags.TryGetValue(tag ?? "", out map)) map = new[] { "info", "Sistema" };
            AppendLog(msg, map[0], map[1]);
        }

        private void AppendLog(string msg, string level, string source)
        {
            var entry = new ActivityLogEntry { Time = DateTime.Now, Level = level, Source = source, Message = (msg ?? "").Replace("\0", "").Trim() };
            if (entry.Message.Length == 0) return;
            RunOnUi(() =>
            {
                _activityLog.Add(entry);
                if (_activityLog.Count > ActivityLogLimit) _activityLog.RemoveRange(0, _activityLog.Count - ActivityLogLimit);
                AppendLogRow(entry);
            });
        }

        // Background work never waits for the UI: updates are queued in order on the dispatcher.
        private void RunOnUi(Action action)
        {
            if (Dispatcher.CheckAccess()) action(); else Dispatcher.BeginInvoke(action);
        }

        private bool LogMatches(ActivityLogEntry entry)
        {
            if (_activityFilter == "all") return true;
            if (_activityFilter == "problems") return entry.Level == "error" || entry.Level == "warn";
            return entry.Source == _activityFilter;
        }

        private SolidColorBrush LevelBrush(string level)
        {
            return level == "error" ? RiskHighText : level == "warn" ? RiskMedText : level == "success" ? RiskLowText : TextSecondary;
        }

        private readonly System.Collections.ObjectModel.ObservableCollection<ActivityLogRow> _activityRows = new System.Collections.ObjectModel.ObservableCollection<ActivityLogRow>();
        private readonly List<ActivityLogEntry> _pendingLogRows = new List<ActivityLogEntry>();
        private bool _logFlushQueued;

        private ActivityLogRow BuildLogRow(ActivityLogEntry entry)
        {
            return new ActivityLogRow { Time = entry.Time.ToString("HH:mm:ss"), Source = entry.Source, Message = entry.Message, Dot = LevelBrush(entry.Level), Text = entry.Level == "error" ? RiskHighText : TextPrimary, Muted = TextSecondary };
        }

        // Lines arriving in a burst are added in one pass per frame, with a single scroll to the end.
        private void AppendLogRow(ActivityLogEntry entry)
        {
            if (_activityLogRows == null || !LogMatches(entry)) return;
            _pendingLogRows.Add(entry);
            if (_logFlushQueued) return;
            _logFlushQueued = true;
            Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(FlushLogRows));
        }

        private void FlushLogRows()
        {
            _logFlushQueued = false;
            var batch = _pendingLogRows.Skip(Math.Max(0, _pendingLogRows.Count - ActivityRowLimit)).ToList();
            _pendingLogRows.Clear();
            if (_activityLogRows == null || batch.Count == 0) return;
            bool following = _activityLogScroll == null || _activityLogScroll.VerticalOffset >= _activityLogScroll.ScrollableHeight - 1;
            int overflow = _activityRows.Count + batch.Count - ActivityRowLimit;
            for (int i = 0; i < overflow && _activityRows.Count > 0; i++) _activityRows.RemoveAt(0);
            foreach (var entry in batch) _activityRows.Add(BuildLogRow(entry));
            if (_activityLogEmpty != null) _activityLogEmpty.Visibility = Visibility.Collapsed;
            if (following && _activityLogScroll != null) _activityLogScroll.ScrollToEnd();
        }

        private void RefreshLogRows()
        {
            if (_activityLogRows == null) return;
            _pendingLogRows.Clear();
            _activityRows.Clear();
            var visible = _activityLog.Where(LogMatches).ToList();
            foreach (var entry in visible.Skip(Math.Max(0, visible.Count - ActivityRowLimit))) _activityRows.Add(BuildLogRow(entry));
            if (_activityLogEmpty != null) _activityLogEmpty.Visibility = _activityRows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            if (_activityLogScroll != null) _activityLogScroll.ScrollToEnd();
        }

        private string ActivityLogText()
        {
            return string.Join("\r\n", _activityLog.Where(LogMatches).Select(e => e.Time.ToString("yyyy-MM-dd HH:mm:ss") + "  " + e.Level.ToUpperInvariant().PadRight(7) + "  " + e.Source.PadRight(15) + "  " + e.Message));
        }

        internal ActivityOperation BeginOperation(string title, string source, int steps)
        {
            var op = new ActivityOperation { Title = title, Source = source, Steps = Math.Max(0, steps) };
            RunOnUi(() => { _operations.Add(op); TrimOperations(); QueueActivityRefresh(); });
            AppendLog(title, "info", source);
            return op;
        }

        internal void StepOperation(ActivityOperation op, string text, bool advance = true, bool log = true)
        {
            RunOnUi(() => { op.Step = text; if (advance && op.Steps > 0) op.Done = Math.Min(op.Steps, op.Done + 1); QueueActivityRefresh(); });
            if (log) AppendLog(text, "info", op.Source);
        }

        internal void CompleteOperation(ActivityOperation op, bool ok, string summary)
        {
            RunOnUi(() =>
            {
                if (op.Finished) return;
                _cachedPages.Clear();
                op.Finished = true; op.Ok = ok; op.Summary = summary; op.Ended = DateTime.Now;
                if (ok && op.Steps > 0) op.Done = op.Steps;
                if (ok) _operationsCompleted++; else _operationsFailed++;
                TrimOperations();
                QueueActivityRefresh();
            });
            AppendLog(summary, ok ? "success" : "error", op.Source);
        }

        // Wraps a one-shot system task (SFC, DISM, upgrades...) so it always ends as completed or failed; preserves cancellation.
        private async Task<bool> RunOperationAsync(string title, string source, Func<ActivityOperation, Task<string>> work)
        {
            var op = BeginOperation(title, source, 0);
            try { CompleteOperation(op, true, await work(op) ?? title + ": finalizado"); return true; }
            catch (OperationCanceledException) { CompleteOperation(op, false, title + ": cancelado por el usuario"); throw; }
            catch (Exception ex) { CompleteOperation(op, false, title + ": " + ex.Message); SetStatus("No se completó: " + title, "Consulta el registro de actividad"); return false; }
        }

        // Console tools print spinners and progress bars; the log keeps only their last meaningful lines.
        private static string LastMeaningfulLines(string output, int count)
        {
            var lines = (output ?? "").Replace("\0", "").Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(l => l.Trim()).Where(l => l.Length > 2 && l.Any(char.IsLetterOrDigit) && !l.All(c => "-\\|/█▒░ %0123456789.".IndexOf(c) >= 0)).ToList();
            return string.Join(" · ", lines.Skip(Math.Max(0, lines.Count - count)));
        }

        private void TrimOperations()
        {
            var finished = _operations.Where(o => o.Finished).ToList();
            foreach (var old in finished.Take(Math.Max(0, finished.Count - 5))) _operations.Remove(old);
        }

        private void QueueActivityRefresh()
        {
            if (_activityRefreshQueued) return;
            _activityRefreshQueued = true; // many steps in one frame collapse into a single UI update
            Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(RefreshActivityUi));
        }

        private void RefreshActivityUi()
        {
            _activityRefreshQueued = false;
            var active = _operations.LastOrDefault(o => !o.Finished);
            if (_footerProgress != null)
            {
                _footerProgress.Visibility = active == null ? Visibility.Collapsed : Visibility.Visible;
                if (active != null)
                {
                    _footerProgress.IsIndeterminate = active.Steps == 0;
                    _footerProgress.Value = active.Steps == 0 ? 0 : active.Done * 100.0 / active.Steps;
                    if (_taskText != null) _taskText.Text = active.Title + (active.Steps > 0 ? " · " + active.Done + "/" + active.Steps : "");
                }
                else if (_taskText != null && _operations.Count > 0) _taskText.Text = _operations[_operations.Count - 1].Ok ? "Listo" : "Terminado con errores";
            }
            if (_activitySummary != null)
                _activitySummary.Text = "En curso " + _operations.Count(o => !o.Finished) + "  ·  Completadas " + _operationsCompleted + "  ·  Con errores " + _operationsFailed;
            if (_activityOpsPanel == null) return;
            _activityOpsPanel.Children.Clear();
            if (_operations.Count == 0)
            {
                _activityOpsPanel.Children.Add(new TextBlock { Text = "No hay operaciones en curso. Lo que apliques o instales aparecerá aquí paso a paso.", Foreground = TextSecondary, FontSize = 12.5, TextWrapping = TextWrapping.Wrap });
                return;
            }
            foreach (var op in Enumerable.Reverse(_operations).Take(6)) _activityOpsPanel.Children.Add(BuildOperationRow(op));
        }

        private UIElement BuildOperationRow(ActivityOperation op)
        {
            var row = new Border { BorderBrush = BorderSubtle, BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(0, 8, 0, 10) };
            var stack = new StackPanel();
            var head = new DockPanel();
            string state = !op.Finished ? (op.Steps > 0 ? op.Done + " de " + op.Steps : "En curso")
                : (op.Ok ? "✓ Completada" : "⚠ Con errores") + " · " + Math.Max(0.1, (op.Ended - op.Started).TotalSeconds).ToString("0.#") + " s";
            var stateText = new TextBlock { Text = state, Foreground = !op.Finished ? CyberCyanBrush : op.Ok ? RiskLowText : RiskHighText, FontSize = 12, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
            DockPanel.SetDock(stateText, Dock.Right);
            head.Children.Add(stateText);
            head.Children.Add(new TextBlock { Text = op.Title, Foreground = TextPrimary, FontSize = 13.5, FontWeight = FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis, Margin = new Thickness(0, 0, 12, 0) });
            stack.Children.Add(head);
            string detail = op.Finished ? op.Summary : op.Step;
            if (!string.IsNullOrEmpty(detail))
                stack.Children.Add(new TextBlock { Text = op.Source + " · " + detail, Foreground = op.Finished && !op.Ok ? RiskHighText : TextSecondary, FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 3, 0, 0) });
            if (!op.Finished)
                stack.Children.Add(new ProgressBar { Height = 4, Maximum = 100, Value = op.Steps == 0 ? 0 : op.Done * 100.0 / op.Steps, IsIndeterminate = op.Steps == 0, Foreground = CyberCyanBrush, Background = BgElevated, BorderThickness = new Thickness(0), Margin = new Thickness(0, 8, 0, 0) });
            row.Child = stack;
            return row;
        }

        // Never blocks the caller (installers, WMI reads) and skips layout when nothing changed.
        private void SetStatus(string status, string task)
        {
            RunOnUi(() =>
            {
                if (_statusText != null && _statusText.Text != status) _statusText.Text = status;
                if (_taskText != null && _taskText.Text != task) _taskText.Text = task;
            });
        }

        private string FormatChassisHeader(Dictionary<string, object> chassis)
        {
            if (chassis == null) return "Equipo Windows";
            bool lap = GetBool(chassis, "isLaptop");
            return (lap ? "Laptop: " : "Desktop: ") + GetStr(chassis, "manufacturer") + " " + GetStr(chassis, "model");
        }

        private Dictionary<string, object> GetDict(Dictionary<string, object> parent, string key)
        {
            if (parent != null && parent.ContainsKey(key) && parent[key] is Dictionary<string, object>)
                return (Dictionary<string, object>)parent[key];
            return new Dictionary<string, object>();
        }

        private List<Dictionary<string, object>> ConvertToDictList(object obj)
        {
            List<Dictionary<string, object>> list = new List<Dictionary<string, object>>();
            if (obj is Dictionary<string, object>)
            {
                list.Add((Dictionary<string, object>)obj);
            }
            else if (obj is IEnumerable)
            {
                foreach (object item in (IEnumerable)obj)
                {
                    if (item is Dictionary<string, object>)
                        list.Add((Dictionary<string, object>)item);
                }
            }
            return list;
        }

        private string GetStr(Dictionary<string, object> d, string k)
        {
            if (d != null && d.ContainsKey(k) && d[k] != null)
                return Convert.ToString(d[k]);
            return "";
        }

        private bool GetBool(Dictionary<string, object> d, string k)
        {
            if (d != null && d.ContainsKey(k) && d[k] != null)
            {
                try { return Convert.ToBoolean(d[k]); } catch { }
            }
            return false;
        }

        private int GetInt(Dictionary<string, object> d, string k)
        {
            if (d != null && d.ContainsKey(k) && d[k] != null)
            {
                try { return Convert.ToInt32(d[k]); } catch { }
            }
            return 0;
        }

        private bool ListContains(Dictionary<string, object> d, string key, string expected)
        {
            if (d != null && d.ContainsKey(key) && d[key] is IEnumerable)
            {
                foreach (object o in (IEnumerable)d[key])
                {
                    if (string.Equals(Convert.ToString(o), expected, StringComparison.OrdinalIgnoreCase))
                        return true;
                }
            }
            return false;
        }
    }
}
