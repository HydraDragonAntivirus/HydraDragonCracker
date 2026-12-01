extern alias real;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Loader;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

[assembly: AssemblyTitle("dnlib")]
[assembly: AssemblyDescription("dnlib managed proxy — HTTP logger + runtime auth bypass")]
[assembly: AssemblyCompany("RikaProxy")]
[assembly: AssemblyProduct("dnlib proxy")]
[assembly: AssemblyVersion("4.5.0.0")]
[assembly: AssemblyFileVersion("4.5.0.0")]
[assembly: AssemblyInformationalVersion("4.5.0-authbypass")]
[assembly: ComVisible(false)]

namespace DnlibProxy;

// ---------------------------------------------------------------------------
// Module initializer — runs as soon as dnlib.dll is loaded by the CLR.
// ---------------------------------------------------------------------------
internal static class ProxyModule
{
    [ModuleInitializer]
    internal static void Initialize()
    {
        ProxyBootstrap.Touch();
    }
}

// ---------------------------------------------------------------------------
// ProxyBootstrap — wires up assembly resolution and HTTP logging.
// Auth/Protection bypass is intentionally absent in this build.
// ---------------------------------------------------------------------------
public static class ProxyBootstrap
{
    private static readonly object InitLock = new();
    private static Assembly? realDnlibAssembly;
    private static bool initialized;
    private static bool analysisStarted;
    private static bool resolving;

    public static void Touch()
    {
        lock (InitLock)
        {
            if (initialized)
                return;

            initialized = true;
            ProxyLog.Write("=== dnlib HTTP-logger + Auth Bypass proxy loaded ===");
            ProxyLog.Write("Proxy assembly: " + typeof(ProxyBootstrap).Assembly.Location);
            ProxyLog.Write("Process: " + Process.GetCurrentProcess().ProcessName + " (" + Environment.ProcessId + ")");
            ProxyLog.Write("[AuthBypass] Runtime method patching enabled — all auth checks will return success.");

            AppDomain.CurrentDomain.AssemblyResolve -= OnAssemblyResolve;
            AppDomain.CurrentDomain.AssemblyResolve += OnAssemblyResolve;
            AssemblyLoadContext.Default.Resolving -= OnAssemblyLoadContextResolving;
            AssemblyLoadContext.Default.Resolving += OnAssemblyLoadContextResolving;

            // Subscribe to HTTP diagnostics as early as possible.
            HttpDiagnosticListener.Subscribe();

            // Hook assembly load to dump dispatcher map at runtime.
            AppDomain.CurrentDomain.AssemblyLoad += OnAssemblyLoad;

            // Check if RikaNET.WinUI is already loaded.
            var already = AppDomain.CurrentDomain.GetAssemblies()
                .FirstOrDefault(a => string.Equals(a.GetName().Name, "RikaNET.WinUI", StringComparison.OrdinalIgnoreCase));
            if (already != null)
            {
                RuntimeDeobfuscator.DumpBackground(already);
                RuntimeMethodPatcher.PatchAssembly(already);
            }

            // RikaNET.Core IL dump da başlat
            var alreadyCore = AppDomain.CurrentDomain.GetAssemblies()
                .FirstOrDefault(a => string.Equals(a.GetName().Name, "RikaNET.Core", StringComparison.OrdinalIgnoreCase));
            if (alreadyCore != null)
            {
                RuntimeDeobfuscator.DumpCoreBackground(alreadyCore);
                RuntimeMethodPatcher.PatchCoreAssembly(alreadyCore);
            }

            PreloadRealAssembly();
            StartAnalysisTimer();
        }
    }

    private static void OnAssemblyLoad(object? sender, AssemblyLoadEventArgs args)
    {
        var name = args.LoadedAssembly.GetName().Name ?? "";
        if (string.Equals(name, "RikaNET.WinUI", StringComparison.OrdinalIgnoreCase))
        {
            RuntimeDeobfuscator.DumpBackground(args.LoadedAssembly);
            RuntimeMethodPatcher.PatchAssembly(args.LoadedAssembly);
        }
        else if (string.Equals(name, "RikaNET.Core", StringComparison.OrdinalIgnoreCase))
        {
            RuntimeDeobfuscator.DumpCoreBackground(args.LoadedAssembly);
            RuntimeMethodPatcher.PatchCoreAssembly(args.LoadedAssembly);
        }
    }

    private static Assembly? OnAssemblyLoadContextResolving(AssemblyLoadContext context, AssemblyName assemblyName)
    {
        if (!IsDnlibRequest(assemblyName))
            return null;

        ProxyLog.Write("AssemblyLoadContext.Resolving: " + assemblyName.FullName);
        return realDnlibAssembly ?? PreloadRealAssembly();
    }

    private static Assembly? OnAssemblyResolve(object? sender, ResolveEventArgs args)
    {
        if (resolving)
            return null;

        try
        {
            resolving = true;
            var assemblyName = new AssemblyName(args.Name);
            if (!IsDnlibRequest(assemblyName))
                return null;

            ProxyLog.Write("AppDomain.AssemblyResolve: " + args.Name);
            return realDnlibAssembly ?? PreloadRealAssembly();
        }
        finally
        {
            resolving = false;
        }
    }

    private static bool IsDnlibRequest(AssemblyName assemblyName)
    {
        return string.Equals(assemblyName.Name, "dnlib", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(assemblyName.Name, "dnlib.real", StringComparison.OrdinalIgnoreCase);
    }

    private static Assembly? PreloadRealAssembly()
    {
        if (realDnlibAssembly != null)
            return realDnlibAssembly;

        realDnlibAssembly = AppDomain.CurrentDomain.GetAssemblies()
            .FirstOrDefault(a => string.Equals(a.GetName().Name, "dnlib.real", StringComparison.OrdinalIgnoreCase));

        if (realDnlibAssembly != null)
        {
            ProxyLog.Write("Real dnlib already loaded: " + realDnlibAssembly.FullName);
            return realDnlibAssembly;
        }

        var realPath = FindRealDnlibPath();
        if (realPath == null)
        {
            ProxyLog.Write("ERROR: real dnlib not found. Put dnlib.real.dll next to the proxy or set REAL_DNLIB_PATH.");
            return null;
        }

        ProxyLog.Write("Loading real dnlib from: " + realPath);

        foreach (var loader in new Func<string, Assembly?>[]
        {
            LoadWithLoadFile,
            LoadWithDefaultContext,
            LoadWithBytes
        })
        {
            try
            {
                realDnlibAssembly = loader(realPath);
                if (realDnlibAssembly != null)
                {
                    ProxyLog.Write("Real dnlib loaded: " + realDnlibAssembly.FullName);
                    return realDnlibAssembly;
                }
            }
            catch (Exception ex)
            {
                ProxyLog.Write("Loader failed: " + loader.Method.Name + " -> " + ex.GetType().Name + ": " + ex.Message);
            }
        }

        ProxyLog.Write("ERROR: all real dnlib loading strategies failed.");
        return null;
    }

    private static Assembly? LoadWithLoadFile(string path) => Assembly.LoadFile(path);
    private static Assembly? LoadWithDefaultContext(string path) => AssemblyLoadContext.Default.LoadFromAssemblyPath(path);
    private static Assembly? LoadWithBytes(string path) => Assembly.Load(File.ReadAllBytes(path));

    private static string? FindRealDnlibPath()
    {
        var candidates = new[]
        {
            Environment.GetEnvironmentVariable("REAL_DNLIB_PATH"),
            Path.Combine(AppContext.BaseDirectory, "dnlib.real.dll"),
            Path.Combine(AppContext.BaseDirectory, "orig.dll"),
            Path.Combine(Path.GetDirectoryName(typeof(ProxyBootstrap).Assembly.Location) ?? AppContext.BaseDirectory, "dnlib.real.dll"),
            Path.Combine(Path.GetDirectoryName(typeof(ProxyBootstrap).Assembly.Location) ?? AppContext.BaseDirectory, "orig.dll"),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "orig.dll")),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "dnlib.real.dll")),
        };

        return candidates.FirstOrDefault(p => !string.IsNullOrWhiteSpace(p) && File.Exists(p));
    }

    private static void StartAnalysisTimer()
    {
        if (analysisStarted)
            return;

        analysisStarted = true;
        ThreadPool.QueueUserWorkItem(_ =>
        {
            try
            {
                Thread.Sleep(2500);
                PerformAnalysis();
            }
            catch (Exception ex)
            {
                ProxyLog.Write("Analysis error: " + ex);
            }
        });
    }

    private static void PerformAnalysis()
    {
        ProxyLog.Write("=== dnlib proxy analysis ===");
        var assemblies = AppDomain.CurrentDomain.GetAssemblies();
        ProxyLog.Write("Loaded assemblies: " + assemblies.Length);

        foreach (var assembly in assemblies.OrderBy(a => a.GetName().Name))
        {
            var name = assembly.GetName().Name ?? "";
            if (name.StartsWith("System", StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "dnlib", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "dnlib.real", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            ProxyLog.Write("Assembly: " + assembly.FullName);
        }

        ProxyLog.Write("=== analysis complete ===");
        ProxyLog.Write("[HttpLog] Waiting for HTTP traffic — trigger login in the app now.");
    }
}

// ---------------------------------------------------------------------------
// ProxyLog — thread-safe append-only log to AppContext.BaseDirectory.
// ---------------------------------------------------------------------------
internal static class ProxyLog
{
    private static readonly object LogLock = new();
    private static readonly string LogPath = GetLogPath();

    public static void Write(string message)
    {
        try
        {
            lock (LogLock)
            {
                var line = "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff") + "] " + message + Environment.NewLine;
                File.AppendAllText(LogPath, line);
                Console.Write(line);
            }
        }
        catch
        {
        }
    }

    private static string GetLogPath()
    {
        try
        {
            return Path.Combine(AppContext.BaseDirectory, "dnlib_proxy_log.txt");
        }
        catch
        {
            return Path.Combine(Path.GetTempPath(), "dnlib_proxy_log.txt");
        }
    }
}

// ---------------------------------------------------------------------------
// HttpDiagnosticListener — subscribes to System.Net.Http DiagnosticSource events
// to intercept every HttpClient request/response made by the app (including
// the Dhr= auth client calls that go to the Rika license server).
//
// Events fired by System.Net.Http:
//   "System.Net.Http.Request"   — before the request is sent
//   "System.Net.Http.Response"  — after the response is received (or on error)
//
// In .NET 5+ the event names changed to use Activity-based model:
//   "System.Net.Http.HttpRequestOut"        (Start/Stop)
//   "System.Net.Http.HttpRequestOut.Start"
//   "System.Net.Http.HttpRequestOut.Stop"
//
// We subscribe to both naming schemes to be safe.
// ---------------------------------------------------------------------------
internal sealed class HttpDiagnosticListener : IObserver<DiagnosticListener>, IObserver<KeyValuePair<string, object?>>
{
    private static readonly HttpDiagnosticListener Instance = new();
    private static int _subscribed;

    // Track active requests by RequestMessage so we can pair them on Stop.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<HttpRequestMessage, long> _requestStart
        = new(ReferenceEqualityComparer.Instance);

    public static void Subscribe()
    {
        if (Interlocked.Exchange(ref _subscribed, 1) != 0)
            return;

        // This fires for every new DiagnosticListener source registered in the process.
        DiagnosticListener.AllListeners.Subscribe(Instance);
        ProxyLog.Write("[HttpLog] DiagnosticListener subscribed — monitoring all HttpClient traffic.");
    }

    // ---- IObserver<DiagnosticListener> ----

    void IObserver<DiagnosticListener>.OnNext(DiagnosticListener listener)
    {
        // Subscribe to System.Net.Http source.
        if (listener.Name == "System.Net.Http" ||
            listener.Name == "HttpHandlerDiagnosticListener")
        {
            ProxyLog.Write("[HttpLog] Subscribing to DiagnosticListener: " + listener.Name);
            listener.Subscribe(Instance);
        }
    }

    void IObserver<DiagnosticListener>.OnError(Exception error) { }
    void IObserver<DiagnosticListener>.OnCompleted() { }

    // ---- IObserver<KeyValuePair<string, object?>> ----

    void IObserver<KeyValuePair<string, object?>>.OnNext(KeyValuePair<string, object?> kvp)
    {
        try
        {
            HandleEvent(kvp.Key, kvp.Value);
        }
        catch (Exception ex)
        {
            ProxyLog.Write("[HttpLog] Event handler error: " + ex.Message);
        }
    }

    void IObserver<KeyValuePair<string, object?>>.OnError(Exception error) { }
    void IObserver<KeyValuePair<string, object?>>.OnCompleted() { }

    // ---- Event dispatch ----

    private static void HandleEvent(string eventName, object? payload)
    {
        switch (eventName)
        {
            // .NET 5+ Activity-based events
            case "System.Net.Http.HttpRequestOut.Start":
                OnRequestStart(payload);
                break;

            case "System.Net.Http.HttpRequestOut.Stop":
                OnRequestStop(payload);
                break;

            // Legacy .NET Core 3.x events
            case "System.Net.Http.Request":
                OnLegacyRequest(payload);
                break;

            case "System.Net.Http.Response":
                OnLegacyResponse(payload);
                break;
        }
    }

    // ---- .NET 5+ handlers ----

    private static void OnRequestStart(object? payload)
    {
        var request = GetProperty<HttpRequestMessage>(payload, "Request");
        if (request == null)
            return;

        _requestStart[request] = Stopwatch.GetTimestamp();

        var sb = new StringBuilder();
        sb.Append("[HttpLog] >>> REQUEST");
        sb.Append("  " + request.Method + " " + request.RequestUri);
        foreach (var h in request.Headers)
            sb.Append(Environment.NewLine + "           Header: " + h.Key + ": " + string.Join(", ", h.Value));

        if (request.Content != null)
        {
            foreach (var h in request.Content.Headers)
                sb.Append(Environment.NewLine + "           Content-Header: " + h.Key + ": " + string.Join(", ", h.Value));

            // Try to read body non-destructively (only for small payloads).
            try
            {
                var bodyTask = request.Content.ReadAsStringAsync();
                if (bodyTask.Wait(200))
                    sb.Append(Environment.NewLine + "           Body: " + TruncateBody(bodyTask.Result));
            }
            catch { }
        }

        ProxyLog.Write(sb.ToString());
    }

    private static void OnRequestStop(object? payload)
    {
        var request  = GetProperty<HttpRequestMessage>(payload, "Request");
        var response = GetProperty<HttpResponseMessage>(payload, "Response");
        var exception = GetProperty<Exception>(payload, "Exception");

        long elapsed = 0;
        if (request != null && _requestStart.TryRemove(request, out var start))
            elapsed = (long)((Stopwatch.GetTimestamp() - start) * 1000.0 / Stopwatch.Frequency);

        if (exception != null)
        {
            ProxyLog.Write("[HttpLog] <<< HTTP ERROR  " +
                (request?.RequestUri?.ToString() ?? "?") +
                "  (" + elapsed + " ms)" +
                "  Exception: " + exception.GetType().Name + ": " + exception.Message);
            return;
        }

        if (response == null)
            return;

        LogResponse(request, response, elapsed);
    }

    // ---- Legacy handlers ----

    private static void OnLegacyRequest(object? payload)
    {
        var request = GetProperty<HttpRequestMessage>(payload, "Request");
        if (request == null) return;

        _requestStart[request] = Stopwatch.GetTimestamp();
        ProxyLog.Write("[HttpLog] >>> REQUEST (legacy)  " + request.Method + " " + request.RequestUri);
    }

    private static void OnLegacyResponse(object? payload)
    {
        var request  = GetProperty<HttpRequestMessage>(payload, "Request");
        var response = GetProperty<HttpResponseMessage>(payload, "Response");
        if (response == null) return;

        long elapsed = 0;
        if (request != null && _requestStart.TryRemove(request, out var start))
            elapsed = (long)((Stopwatch.GetTimestamp() - start) * 1000.0 / Stopwatch.Frequency);

        LogResponse(request, response, elapsed);
    }

    // ---- Core response logger ----

    private static void LogResponse(HttpRequestMessage? request, HttpResponseMessage response, long elapsedMs)
    {
        var sb = new StringBuilder();
        sb.Append("[HttpLog] <<< RESPONSE");
        sb.Append("  " + (int)response.StatusCode + " " + response.ReasonPhrase);
        sb.Append("  " + (request?.RequestUri?.ToString() ?? "?"));
        sb.Append("  (" + elapsedMs + " ms)");

        foreach (var h in response.Headers)
            sb.Append(Environment.NewLine + "           Header: " + h.Key + ": " + string.Join(", ", h.Value));

        if (response.Content != null)
        {
            foreach (var h in response.Content.Headers)
                sb.Append(Environment.NewLine + "           Content-Header: " + h.Key + ": " + string.Join(", ", h.Value));

            // Read body — this is the key data we want to capture.
            try
            {
                // Use synchronous path to avoid deadlocks in the diagnostic callback.
                var bodyTask = response.Content.ReadAsStringAsync();
                if (bodyTask.Wait(3000))
                {
                    var body = bodyTask.Result;
                    sb.Append(Environment.NewLine + "           Body (" + body.Length + " chars): " + TruncateBody(body));
                }
                else
                {
                    sb.Append(Environment.NewLine + "           Body: [timed out reading]");
                }
            }
            catch (Exception ex)
            {
                sb.Append(Environment.NewLine + "           Body: [read error: " + ex.Message + "]");
            }
        }

        ProxyLog.Write(sb.ToString());
    }

    // ---- Helpers ----

    private static T? GetProperty<T>(object? payload, string name) where T : class
    {
        if (payload == null)
            return null;

        try
        {
            return payload.GetType()
                          .GetProperty(name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
                          ?.GetValue(payload) as T;
        }
        catch
        {
            return null;
        }
    }

    private static string TruncateBody(string body, int max = 4096)
    {
        if (body.Length <= max)
            return body;
        return body.Substring(0, max) + $"... [{body.Length - max} more chars]";
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// RuntimeDeobfuscator
// dnlib.real ile RikaNET.WinUI.dll'yi okur, tüm type/method/IL'i
// okunabilir text olarak RikaNET.WinUI.il.txt dosyasına yazar.
// de4dot kullanılmaz — doğrudan dnlib ile raw IL dump.
// ──────────────────────────────────────────────────────────────────────────────
internal static class RuntimeDeobfuscator
{
    private static int _dumped = 0;
    private static int _dumpedCore = 0;

    public static void DumpCoreBackground(Assembly target)
    {
        if (Interlocked.Exchange(ref _dumpedCore, 1) != 0)
            return;

        ProxyLog.Write($"[RuntimeDeobf] DumpCoreBackground started for {target.GetName().Name}");

        var t = new Thread(() =>
        {
            try
            {
                DumpCoreInternal(target);
            }
            catch (Exception ex)
            {
                try { ProxyLog.Write($"[RuntimeDeobf] Core FATAL: {ex}"); } catch { }
            }
        });
        t.IsBackground = true;
        t.Name = "RuntimeDeobfCore";
        t.Start();
    }

    private static void DumpCoreInternal(Assembly target)
    {
        string dllPath = target.Location;
        if (string.IsNullOrEmpty(dllPath) || !File.Exists(dllPath))
        {
            ProxyLog.Write($"[RuntimeDeobf] Core DLL path not found: '{dllPath}'");
            return;
        }

        string outTxt = Path.Combine(
            Path.GetDirectoryName(dllPath)!,
            Path.GetFileNameWithoutExtension(dllPath) + ".il.txt");

        ProxyLog.Write($"[RuntimeDeobf] Core IL dump started: {dllPath}");

        try
        {
            var modCtx = real::dnlib.DotNet.ModuleDef.CreateModuleContext();
            using var module = real::dnlib.DotNet.ModuleDefMD.Load(dllPath, modCtx);

            using var sw = new StreamWriter(outTxt, append: false, encoding: Encoding.UTF8);
            sw.WriteLine($"// IL Dump of {module.Name}  [{DateTime.Now:yyyy-MM-dd HH:mm:ss}]");
            sw.WriteLine($"// Assembly: {module.Assembly?.FullName}");
            sw.WriteLine();

            int methodCount = 0;

            foreach (var type in module.GetTypes())
            {
                sw.WriteLine($"// ════════════════════════════════════════════════════════");
                sw.Write(".class ");
                if (type.IsPublic) sw.Write("public ");
                else if (type.IsNotPublic) sw.Write("private ");
                if (type.IsSealed) sw.Write("sealed ");
                if (type.IsAbstract && !type.IsInterface) sw.Write("abstract ");
                if (type.IsInterface) sw.Write("interface ");
                sw.WriteLine(type.FullName);
                sw.WriteLine("{");

                foreach (var field in type.Fields)
                {
                    string fa = field.IsPublic ? "public" :
                                field.IsFamily ? "protected" :
                                field.IsPrivate ? "private" : "internal";
                    string fs = field.IsStatic ? " static" : "";
                    sw.WriteLine($"  .field {fa}{fs} {field.FieldType.FullName} {field.Name}");
                }
                if (type.Fields.Count > 0) sw.WriteLine();

                foreach (var method in type.Methods)
                {
                    methodCount++;
                    string ma = method.IsPublic ? "public" :
                                method.IsFamily ? "protected" :
                                method.IsPrivate ? "private" : "internal";
                    string ms = method.IsStatic ? " static" : "";

                    sw.Write($"  .method {ma}{ms} ");
                    sw.Write($"{method.ReturnType.FullName} ");
                    sw.Write($"{method.Name}(");
                    var paramList = method.Parameters
                        .Where(p => p.IsNormalMethodParameter)
                        .Select(p => $"{p.Type.FullName} {p.Name}");
                    sw.Write(string.Join(", ", paramList));
                    sw.WriteLine($")  // Token: 0x{method.MDToken.Raw:X8}");
                    sw.WriteLine("  {");

                    if (method.HasBody && method.Body != null)
                    {
                        var body = method.Body;
                        sw.WriteLine($"    .maxstack {body.MaxStack}");

                        if (body.HasVariables)
                        {
                            sw.Write("    .locals init (");
                            sw.Write(string.Join(", ",
                                body.Variables.Select(v => $"{v.Type.FullName} V_{v.Index}")));
                            sw.WriteLine(")");
                        }

                        sw.WriteLine();

                        foreach (var instr in body.Instructions)
                        {
                            string operandStr = "";
                            if (instr.Operand != null)
                            {
                                operandStr = instr.Operand switch
                                {
                                    real::dnlib.DotNet.IMethod m2 =>
                                        $" {m2.DeclaringType?.FullName}::{m2.Name}",
                                    real::dnlib.DotNet.IField f =>
                                        $" {f.DeclaringType?.FullName}::{f.Name}",
                                    real::dnlib.DotNet.ITypeDefOrRef t2 =>
                                        $" {t2.FullName}",
                                    real::dnlib.DotNet.Emit.Instruction tgt =>
                                        $" IL_{tgt.Offset:X4}",
                                    string s =>
                                        $" \"{s.Replace("\\", "\\\\").Replace("\"", "\\\"")}\"",
                                    _ => $" {instr.Operand}"
                                };
                            }
                            sw.WriteLine($"    IL_{instr.Offset:X4}: {instr.OpCode.Name}{operandStr}");
                        }
                    }
                    else
                    {
                        sw.WriteLine("    // no body");
                    }

                    sw.WriteLine("  } // end method");
                    sw.WriteLine();
                }

                sw.WriteLine("} // end class");
                sw.WriteLine();
            }

            sw.WriteLine($"// Total methods: {methodCount}");
            ProxyLog.Write($"[RuntimeDeobf] ✓ Core IL dump: {methodCount} methods → {outTxt}");
        }
        catch (Exception ex)
        {
            ProxyLog.Write($"[RuntimeDeobf] Core IL dump FAILED: {ex.GetType().Name}: {ex.Message}");
        }
    }

    public static void DumpBackground(Assembly target)
    {
        if (Interlocked.Exchange(ref _dumped, 1) != 0)
            return;

        ProxyLog.Write($"[RuntimeDeobf] DumpBackground started for {target.GetName().Name}");

        var t = new Thread(() =>
        {
            try
            {
                DumpInternal(target);
            }
            catch (Exception ex)
            {
                try { ProxyLog.Write($"[RuntimeDeobf] FATAL: {ex}"); } catch { /* ignore */ }
            }
        });
        t.IsBackground = true;
        t.Name = "RuntimeDeobf";
        t.Start();
    }


    [DllImport("kernel32.dll")]
    private static extern IntPtr OpenThread(int dwDesiredAccess, bool bInheritHandle, uint dwThreadId);

    [DllImport("kernel32.dll")]
    private static extern uint SuspendThread(IntPtr hThread);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr hObject);

    private static void DumpInternal(Assembly target)
    {
        // ── Adım 1: ConfuserEx dispatcher'ından token→isim map'i çıkar ───────
        // Dispatcher: sealed class, public static object Invoke(string, object[])
        // İç yapı: string[] array'inden key → token resolve
        // ── Adım 2: dnlib.real ile tam IL dump + map'i yaz ───────────────────
        // ── Adım 3: Process thread'lerini suspend et, kullanıcıya dnSpy uyarısı

        string dllPath = target.Location;
        if (string.IsNullOrEmpty(dllPath) || !File.Exists(dllPath))
        {
            ProxyLog.Write($"[RuntimeDeobf] DLL path not found: '{dllPath}'");
            return;
        }

        string outTxt = Path.Combine(
            Path.GetDirectoryName(dllPath)!,
            Path.GetFileNameWithoutExtension(dllPath) + ".il.txt");

        ProxyLog.Write($"[RuntimeDeobf] IL dump started: {dllPath}");

        // ── 1. Dispatcher string map: ldstr key → çözümlenmiş string ─────────
        // ConfuserEx string encryption: her string bir base64 key ile dispatcher'a gönderilir
        // Dispatcher: public static object Invoke(string key, object[] args) → string döner
        // IL dump'tan tüm ldstr key'lerini çıkar, dispatcher'a gönder, sonucu kaydet
        var stringMap = new Dictionary<string, string>(); // base64_key → plain_string

        try
        {
            // Dispatcher class'ını bul: sealed, static method (string, object[]) → object
            Type? dispatcherType = null;
            MethodInfo? dispatcherMethod = null;

            foreach (var t in target.GetTypes())
            {
                if (!t.IsSealed) continue;

                foreach (var m in t.GetMethods(BindingFlags.Public | BindingFlags.Static))
                {
                    var prms = m.GetParameters();
                    if (prms.Length == 2
                        && prms[0].ParameterType == typeof(string)
                        && prms[1].ParameterType == typeof(object[])
                        && m.ReturnType == typeof(object))
                    {
                        dispatcherType   = t;
                        dispatcherMethod = m;
                        break;
                    }
                }

                if (dispatcherType != null) break;
            }

            if (dispatcherMethod == null)
            {
                ProxyLog.Write("[RuntimeDeobf] Dispatcher method not found — skipping string map");
            }
            else
            {
                ProxyLog.Write($"[RuntimeDeobf] Dispatcher: {dispatcherType!.FullName}::{dispatcherMethod.Name}");

                // IL dump dosyasından tüm ldstr key'lerini çıkar
                // Pattern: IL_XXXX: ldstr "base64key="
                var ilDumpPath = Path.Combine(
                    Path.GetDirectoryName(dllPath)!,
                    Path.GetFileNameWithoutExtension(dllPath) + ".il.txt");

                var keys = new HashSet<string>();

                if (File.Exists(ilDumpPath))
                {
                    // IL dump büyük — satır satır oku
                    foreach (var line in File.ReadLines(ilDumpPath))
                    {
                        // IL_XXXX: ldstr "XXXXXX"
                        var idx = line.IndexOf("ldstr \"", StringComparison.Ordinal);
                        if (idx < 0) continue;
                        int start = idx + 7;
                        int end = line.LastIndexOf('"');
                        if (end <= start) continue;
                        var key = line.Substring(start, end - start);
                        if (IsBase64(key))
                            keys.Add(key);
                    }
                    ProxyLog.Write($"[RuntimeDeobf] Found {keys.Count} unique base64 ldstr keys in IL dump");
                }
                else
                {
                    // IL dump yok — tüm assemblydeki string literal'leri reflection ile çek
                    // Module'deki tüm UserStrings'i iterate et
                    ProxyLog.Write("[RuntimeDeobf] IL dump not found, using module string heap");
                    var module = target.ManifestModule;
                    // Token range: 0x70000001..0x70FFFFFF (UserString heap)
                    for (int tok = 0x70000001; tok <= 0x7000FFFF; tok++)
                    {
                        try
                        {
                            string s = module.ResolveString(tok);
                            if (IsBase64(s)) keys.Add(s);
                        }
                        catch { break; }
                    }
                    ProxyLog.Write($"[RuntimeDeobf] Found {keys.Count} base64 strings in UserString heap");
                }

                // Her key'i dispatcher'a gönder → string çöz
                // ConfuserEx dispatcher: key = base64(xor(token_bytes, seed))
                // String encryption key'leri: dispatcher string döndürür
                // Method proxy key'leri: dispatcher MethodBase çağırır, exception atar
                int resolved = 0, failed = 0;
                var empty = Array.Empty<object>();
                var failedKeys = new List<string>();

                foreach (var key in keys)
                {
                    try
                    {
                        object? result = dispatcherMethod.Invoke(null, new object?[] { key, empty });
                        if (result is string s)
                        {
                            stringMap[key] = s;
                            resolved++;
                        }
                        else if (result is MethodBase mb)
                        {
                            // Method proxy key — method ismini kaydet
                            stringMap[key] = $"[METHOD] {mb.DeclaringType?.FullName}::{mb.Name}({string.Join(", ", mb.GetParameters().Select(p => p.ParameterType.Name))})";
                            resolved++;
                        }
                        else if (result != null)
                        {
                            stringMap[key] = result.ToString() ?? "";
                            resolved++;
                        }
                        else
                        {
                            // null döndü — void method veya boş string
                            stringMap[key] = "[null]";
                            resolved++;
                        }
                    }
                    catch (TargetInvocationException tex)
                    {
                        // İç exception mesajını kaydet — token/string bilgisi içerebilir
                        var inner = tex.InnerException;
                        failedKeys.Add(key);
                        if (inner != null)
                            stringMap[key] = $"[EX:{inner.GetType().Name}] {inner.Message}";
                        failed++;
                    }
                    catch (Exception ex)
                    {
                        failedKeys.Add(key);
                        stringMap[key] = $"[EX:{ex.GetType().Name}] {ex.Message}";
                        failed++;
                    }
                }

                ProxyLog.Write($"[RuntimeDeobf] String map: {resolved} resolved, {failed} failed");

                // String map'i dosyaya yaz
                string mapPath = Path.Combine(
                    Path.GetDirectoryName(dllPath)!,
                    "RikaNET.WinUI.strings.txt");

                using var mapWriter = new StreamWriter(mapPath, append: false, encoding: Encoding.UTF8);
                mapWriter.WriteLine($"// ConfuserEx String Map — {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
                mapWriter.WriteLine($"// {stringMap.Count} strings resolved");
                mapWriter.WriteLine();
                foreach (var kv in stringMap.OrderBy(x => x.Key))
                    mapWriter.WriteLine($"{kv.Key}\t=>\t{kv.Value}");

                ProxyLog.Write($"[RuntimeDeobf] ✓ String map written: {mapPath}");
            }
        }
        catch (Exception ex)
        {
            ProxyLog.Write($"[RuntimeDeobf] String map FAILED (non-fatal): {ex.Message}");
        }

        // tokenMap artık kullanılmıyor — stringMap ile çalışıyoruz
        var tokenMap = new Dictionary<int, MethodBase>();
        var keyMap   = new Dictionary<string, MethodBase>();

        // ── 2. dnlib.real ile tam IL dump ─────────────────────────────────────
        try
        {
            var modCtx = real::dnlib.DotNet.ModuleDef.CreateModuleContext();
            using var module = real::dnlib.DotNet.ModuleDefMD.Load(dllPath, modCtx);

            using var sw = new StreamWriter(outTxt, append: false, encoding: Encoding.UTF8);
            sw.WriteLine($"// IL Dump of {module.Name}  [{DateTime.Now:yyyy-MM-dd HH:mm:ss}]");
            sw.WriteLine($"// Assembly: {module.Assembly?.FullName}");
            if (keyMap.Count > 0)
                sw.WriteLine($"// Dispatcher key map: {keyMap.Count} entries resolved");
            sw.WriteLine();

            int methodCount = 0;

            foreach (var type in module.GetTypes())
            {
                sw.WriteLine($"// ════════════════════════════════════════════════════════");
                sw.Write(".class ");
                if (type.IsPublic) sw.Write("public ");
                else if (type.IsNotPublic) sw.Write("private ");
                if (type.IsSealed) sw.Write("sealed ");
                if (type.IsAbstract && !type.IsInterface) sw.Write("abstract ");
                if (type.IsInterface) sw.Write("interface ");
                sw.WriteLine(type.FullName);

                if (type.BaseType != null && type.BaseType.FullName != "System.Object")
                    sw.WriteLine($"  extends {type.BaseType.FullName}");

                sw.WriteLine("{");

                foreach (var field in type.Fields)
                {
                    string fa = field.IsPublic ? "public" :
                                field.IsFamily ? "protected" :
                                field.IsPrivate ? "private" : "internal";
                    string fs = field.IsStatic ? " static" : "";
                    sw.WriteLine($"  .field {fa}{fs} {field.FieldType.FullName} {field.Name}");
                }
                if (type.Fields.Count > 0) sw.WriteLine();

                foreach (var prop in type.Properties)
                    sw.WriteLine($"  .property {prop.PropertySig?.RetType?.FullName} {prop.Name}");
                if (type.Properties.Count > 0) sw.WriteLine();

                foreach (var method in type.Methods)
                {
                    methodCount++;

                    string ma = method.IsPublic ? "public" :
                                method.IsFamily ? "protected" :
                                method.IsPrivate ? "private" : "internal";
                    string ms = method.IsStatic ? " static" : "";
                    string mab = method.IsAbstract ? " abstract" : "";
                    string mv = method.IsVirtual && !method.IsAbstract ? " virtual" : "";

                    uint rawToken = method.MDToken.Raw;

                    // Token map'inden gerçek isim var mı?
                    string? realName = null;
                    if (tokenMap.TryGetValue((int)rawToken, out var mb))
                        realName = $"{mb.DeclaringType?.FullName}::{mb.Name}";

                    sw.Write($"  .method {ma}{ms}{mab}{mv} ");
                    sw.Write($"{method.ReturnType.FullName} ");
                    sw.Write($"{method.Name}(");
                    var paramList = method.Parameters
                        .Where(p => p.IsNormalMethodParameter)
                        .Select(p => $"{p.Type.FullName} {p.Name}");
                    sw.Write(string.Join(", ", paramList));
                    sw.Write($")  // Token: 0x{rawToken:X8}");
                    if (realName != null) sw.Write($"  /* → {realName} */");
                    sw.WriteLine();
                    sw.WriteLine("  {");

                    if (method.HasBody && method.Body != null)
                    {
                        var body = method.Body;
                        sw.WriteLine($"    .maxstack {body.MaxStack}");

                        if (body.HasVariables)
                        {
                            sw.Write("    .locals init (");
                            sw.Write(string.Join(", ",
                                body.Variables.Select(v => $"{v.Type.FullName} V_{v.Index}")));
                            sw.WriteLine(")");
                        }

                        sw.WriteLine();

                        foreach (var instr in body.Instructions)
                        {
                            string operandStr = "";
                            if (instr.Operand != null)
                            {
                                operandStr = instr.Operand switch
                                {
                                    real::dnlib.DotNet.IMethod m2 =>
                                        $" {m2.DeclaringType?.FullName}::{m2.Name}",
                                    real::dnlib.DotNet.IField f =>
                                        $" {f.DeclaringType?.FullName}::{f.Name}",
                                    real::dnlib.DotNet.ITypeDefOrRef t2 =>
                                        $" {t2.FullName}",
                                    real::dnlib.DotNet.Emit.Instruction tgt =>
                                        $" IL_{tgt.Offset:X4}",
                                    string s =>
                                        $" \"{s.Replace("\\", "\\\\").Replace("\"", "\\\"")}\"",
                                    _ => $" {instr.Operand}"
                                };

                                // Dispatcher call pattern: ldstr key → call dispatcher
                                // ldstr'den sonra gelen key'i çözümlemeye çalış
                            }

                            sw.WriteLine($"    IL_{instr.Offset:X4}: {instr.OpCode.Name}{operandStr}");
                        }

                        if (body.HasExceptionHandlers)
                        {
                            sw.WriteLine();
                            foreach (var eh in body.ExceptionHandlers)
                            {
                                sw.WriteLine($"    .try IL_{eh.TryStart?.Offset:X4}..IL_{eh.TryEnd?.Offset:X4}");
                                sw.WriteLine($"    .catch {eh.CatchType?.FullName} IL_{eh.HandlerStart?.Offset:X4}..IL_{eh.HandlerEnd?.Offset:X4}");
                            }
                        }
                    }
                    else
                    {
                        sw.WriteLine("    // no body");
                    }

                    sw.WriteLine("  } // end method");
                    sw.WriteLine();
                }

                sw.WriteLine("} // end class");
                sw.WriteLine();
            }

            sw.WriteLine($"// Total methods: {methodCount}");
            ProxyLog.Write($"[RuntimeDeobf] ✓ IL dump: {methodCount} methods → {outTxt}");
        }
        catch (Exception ex)
        {
            ProxyLog.Write($"[RuntimeDeobf] IL dump FAILED: {ex.GetType().Name}: {ex.Message}");
            if (ex.InnerException != null)
                ProxyLog.Write($"[RuntimeDeobf] Inner: {ex.InnerException.Message}");
        }

        // ── 3. dnSpy breakpoint uyarısı ──────────────────────────────────────
        int pid = Environment.ProcessId;
        ProxyLog.Write($"[RuntimeDeobf] IL dump tamamlandı. PID={pid}");
        ProxyLog.Write($"[RuntimeDeobf] >>> dnSpy (64-bit) ile attach et:");
        ProxyLog.Write($"[RuntimeDeobf] >>>   Debug > Attach to Process > PID {pid}");
        ProxyLog.Write($"[RuntimeDeobf] >>> Attach sonrası otomatik breakpoint tetiklenecek.");
        ProxyLog.Write($"[RuntimeDeobf] >>> dnSpy'da: Debug > Windows > Modules > RikaNET.WinUI > sağ tık > Decompile");

        // Debugger attach bekle — attach olunca Debugger.Break() ile dur
        // SuspendThread kullanmıyoruz çünkü tüm thread'leri dondurursa
        // dnSpy attach edemez (managed debugger thread'e ihtiyaç duyar)
        ProxyLog.Write($"[RuntimeDeobf] Debugger attach bekleniyor (30 sn timeout)...");

        int waited = 0;
        while (!System.Diagnostics.Debugger.IsAttached && waited < 30000)
        {
            Thread.Sleep(500);
            waited += 500;
        }

        if (System.Diagnostics.Debugger.IsAttached)
        {
            ProxyLog.Write($"[RuntimeDeobf] ✓ Debugger attach edildi! Breakpoint tetikleniyor...");
            System.Diagnostics.Debugger.Break(); // dnSpy bu noktada duracak
        }
        else
        {
            ProxyLog.Write($"[RuntimeDeobf] Debugger attach olmadı (30 sn geçti). Process devam ediyor.");
            ProxyLog.Write($"[RuntimeDeobf] IL dump'u incelemek için: {Path.Combine(Path.GetDirectoryName(target.Location)!, Path.GetFileNameWithoutExtension(target.Location) + ".il.txt")}");
        }
    }

    // kernel32 P/Invokes — suspend mantığı kaldırıldı ama signature'lar bırakıldı
    // (TypeForwarder veya başka kullanım için)
    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    private static bool IsBase64(string s)
    {
        if (string.IsNullOrEmpty(s) || s.Length % 4 != 0) return false;
        return System.Text.RegularExpressions.Regex.IsMatch(s, @"^[A-Za-z0-9+/]*={0,2}$");
    }
}
