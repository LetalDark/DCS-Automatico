using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

/// <summary>
/// Datos para saber por qué un SR-ClientRadio abierto no se ve (retenido antes de arrancar, suspendido, atascado, colgado...), por PID y
/// sin admin, para dejarlos en launcher-log.txt antes de que el jugador pueda cerrarlo. Una línea por proceso.
/// Cada campo se lee por su cuenta (un fallo en uno solo anota "no disponible (...)" y no afecta a los demás) y todo el diagnóstico
/// tiene un tope de <see cref="Tope"/>: lo que no ha contestado a tiempo sale como "sin respuesta".
/// NUNCA se lee el bloque de entorno del proceso (lleva SRS_EAM_PASSWORD): la línea de comandos la da el kernel
/// (NtQueryInformationProcess, ProcessCommandLineInformation), no se recorre la memoria del proceso en busca de ella.
/// Los campos entran como delegados para probar cada uno con fallos simulados.
/// </summary>
public sealed class DiagnosticoProceso
{
    public static readonly TimeSpan Tope = TimeSpan.FromSeconds(2);

    /// <summary>Lo que comparten los campos de un mismo proceso. La ruta del exe se pide una sola vez (y si falla, falla igual para todos).</summary>
    public sealed class Contexto
    {
        private readonly Lazy<string?> _ruta;

        public Contexto(int pid, DateTime? inicio, Func<int, string?> rutaDe, string? carpetaCliente)
        {
            Pid = pid;
            Inicio = inicio;
            CarpetaCliente = carpetaCliente;
            _ruta = new Lazy<string?>(() => rutaDe(pid));
        }

        public int Pid { get; }
        /// <summary>Hora de inicio ya conocida por el launcher (null si el proceso va elevado).</summary>
        public DateTime? Inicio { get; }
        /// <summary>Carpeta Client de la instalación: respaldo si no se saca la ruta del exe.</summary>
        public string? CarpetaCliente { get; }
        /// <summary>Ruta del exe (QueryFullProcessImageName). Lanza si no se pudo.</summary>
        public string? RutaExe => _ruta.Value;
    }

    public sealed record Campo(string Nombre, Func<Contexto, string> Leer);

    private readonly IReadOnlyList<Campo> _campos;
    private readonly Func<int, string?> _rutaDe;
    private readonly string? _carpetaCliente;
    private readonly TimeSpan _tope;

    public DiagnosticoProceso(IReadOnlyList<Campo> campos, Func<int, string?> rutaDe, string? carpetaCliente, TimeSpan? tope = null)
    {
        _campos = campos;
        _rutaDe = rutaDe;
        _carpetaCliente = carpetaCliente;
        _tope = tope ?? Tope;
    }

    /// <summary>La versión real: lee Windows. <paramref name="carpetaCliente"/> = Client\ de la instalación (respaldo para clientlog.txt).</summary>
    public static DiagnosticoProceso Real(string? carpetaCliente)
    {
        var av = new Lazy<string>(() => FormatoDiagnostico.Antivirus(Nativo.NombresAntivirus()));
        var campos = new List<Campo>
        {
            new("hilos", c => Nativo.Hilos(c.Pid)),
            new("cpu", c => Nativo.Cpu(c.Pid)),
            new("módulos", c => Nativo.Modulos(c.Pid)),
            new("exe", c => Nativo.Exe(c.RutaExe)),
            new("orden", c => Nativo.LineaDeComandos(c.Pid)),
            new("padre", c => Nativo.Padre(c.Pid, c.Inicio)),
            new("elevación", c => Nativo.Elevacion(c.Pid)),
            new("clientlog", c => Nativo.ClientLog(c)),
            new("antivirus", _ => av.Value),
        };
        return new DiagnosticoProceso(campos, Nativo.RutaImagen, carpetaCliente);
    }

    /// <summary>La línea para el log. No lanza (salvo que se cancele antes de empezar): cada campo se protege solo.</summary>
    public async Task<string> DiagnosticarAsync(int pid, DateTime? inicio, CancellationToken ct)
    {
        var ctx = new Contexto(pid, inicio, _rutaDe, _carpetaCliente);
        var tareas = _campos.Select(c => Task.Run(() =>
        {
            try { return c.Leer(ctx); }
            catch (Exception ex) { return FormatoDiagnostico.Fallo(ex); }
        })).ToArray();

        try
        {
            await Task.WhenAny(Task.WhenAll(tareas), Task.Delay(_tope, ct)).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // se anota lo que haya
        }

        var segundos = _tope.TotalSeconds.ToString("0.#", CultureInfo.InvariantCulture);
        var resultados = _campos.Select((c, i) =>
            (c.Nombre, tareas[i].IsCompletedSuccessfully ? tareas[i].Result : $"sin respuesta en {segundos} s"));
        return FormatoDiagnostico.Linea(pid, resultados);
    }

    /// <summary>Lectura real de Windows, un método por campo. Cada uno lanza si no puede: lo recoge el que llama.</summary>
    internal static class Nativo
    {
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const uint PROCESS_QUERY_INFORMATION = 0x0400;
        private const uint PROCESS_VM_READ = 0x0010;
        private const uint TOKEN_QUERY = 0x0008;
        private const int TokenElevation = 20;
        private const int ProcessCommandLineInformation = 60;
        private const uint LIST_MODULES_ALL = 0x03;
        private const uint TH32CS_SNAPPROCESS = 0x2;
        private const int ERROR_ACCESS_DENIED = 5;
        private const int MaxBytesCola = 64 * 1024;

        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint acceso, bool heredar, int pid);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryFullProcessImageNameW(IntPtr h, uint flags, StringBuilder nombre, ref uint tam);
        [DllImport("kernel32.dll", EntryPoint = "K32EnumProcessModulesEx", SetLastError = true)]
        private static extern bool EnumProcessModulesEx(IntPtr h, [Out] IntPtr[] modulos, uint tam, out uint necesario, uint filtro);
        [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(IntPtr proceso, uint acceso, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(IntPtr token, int clase, out int datos, int tam, out int devueltos);
        [DllImport("ntdll.dll")] private static extern int NtQueryInformationProcess(IntPtr h, int clase, IntPtr datos, uint tam, out uint devueltos);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr CreateToolhelp32Snapshot(uint banderas, uint pid);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool Process32FirstW(IntPtr snap, ref ProcessEntry32 e);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool Process32NextW(IntPtr snap, ref ProcessEntry32 e);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct ProcessEntry32
        {
            public uint dwSize, cntUsage, th32ProcessID;
            public UIntPtr th32DefaultHeapID;
            public uint th32ModuleID, cntThreads, th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExeFile;
        }

        private static IntPtr Abrir(int pid, uint acceso)
        {
            var h = OpenProcess(acceso, false, pid);
            if (h == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            return h;
        }

        public static string? RutaImagen(int pid)
        {
            var h = Abrir(pid, PROCESS_QUERY_LIMITED_INFORMATION);
            try
            {
                var sb = new StringBuilder(1024);
                var tam = (uint)sb.Capacity;
                if (!QueryFullProcessImageNameW(h, 0, sb, ref tam)) throw new Win32Exception(Marshal.GetLastWin32Error());
                return sb.ToString();
            }
            finally { CloseHandle(h); }
        }

        public static string Exe(string? ruta)
        {
            if (string.IsNullOrEmpty(ruta)) return "sin ruta";
            var partes = new List<string> { ruta };
            try { partes.Add($"versión {FileVersionInfo.GetVersionInfo(ruta).ProductVersion ?? "?"}"); }
            catch (Exception ex) { partes.Add($"versión {FormatoDiagnostico.Fallo(ex)}"); }
            try
            {
                var f = new FileInfo(ruta);
                partes.Add($"archivo del {f.LastWriteTime:yyyy-MM-dd HH:mm:ss}, {f.Length} bytes");
            }
            catch (Exception ex) { partes.Add($"archivo {FormatoDiagnostico.Fallo(ex)}"); }
            return string.Join(", ", partes);
        }

        public static string Hilos(int pid)
        {
            using var p = Process.GetProcessById(pid);
            var lista = new List<(string, string?)>();
            foreach (ProcessThread t in p.Threads)
            {
                string estado;
                string? espera = null;
                try
                {
                    estado = t.ThreadState.ToString();
                    if (t.ThreadState == System.Diagnostics.ThreadState.Wait) espera = t.WaitReason.ToString();
                }
                catch (Exception) { estado = "?"; }
                lista.Add((estado, espera));
                t.Dispose();
            }
            return FormatoDiagnostico.Hilos(lista);
        }

        public static string Cpu(int pid)
        {
            using var p = Process.GetProcessById(pid);
            return FormatoDiagnostico.Cpu(p.TotalProcessorTime);
        }

        /// <summary>EnumProcessModulesEx lee la lista de módulos del PEB del proceso: en uno retenido antes de arrancar no existe.</summary>
        public static string Modulos(int pid)
        {
            IntPtr h;
            try { h = Abrir(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ); }
            catch (Win32Exception w) { return $"no legibles (al abrir el proceso: {FormatoDiagnostico.ErrorWin32(w.NativeErrorCode)})"; }
            try
            {
                var buf = new IntPtr[1024];
                if (!EnumProcessModulesEx(h, buf, (uint)(buf.Length * IntPtr.Size), out var necesario, LIST_MODULES_ALL))
                    return $"no legibles ({FormatoDiagnostico.ErrorWin32(Marshal.GetLastWin32Error())})";
                return $"{necesario / IntPtr.Size} legibles";
            }
            finally { CloseHandle(h); }
        }

        public static string LineaDeComandos(int pid)
        {
            var h = Abrir(pid, PROCESS_QUERY_LIMITED_INFORMATION);
            var buf = IntPtr.Zero;
            try
            {
                uint tam = 1024;
                for (var intento = 0; intento < 3; intento++)
                {
                    buf = Marshal.AllocHGlobal((int)tam);
                    var estado = NtQueryInformationProcess(h, ProcessCommandLineInformation, buf, tam, out var necesario);
                    if (estado == 0)
                    {
                        // UNICODE_STRING { ushort Length; ushort MaximumLength; PWSTR Buffer } y los caracteres, todo en este mismo buffer
                        var largo = (ushort)Marshal.ReadInt16(buf, 0);
                        var texto = Marshal.PtrToStringUni(Marshal.ReadIntPtr(buf, IntPtr.Size == 8 ? 8 : 4), largo / 2);
                        return texto ?? "";
                    }
                    Marshal.FreeHGlobal(buf);
                    buf = IntPtr.Zero;
                    // STATUS_INFO_LENGTH_MISMATCH / STATUS_BUFFER_OVERFLOW / STATUS_BUFFER_TOO_SMALL: se repite con el tamaño que pide
                    if ((uint)estado is 0xC0000004u or 0x80000005u or 0xC0000023u && necesario > tam) { tam = necesario; continue; }
                    throw new InvalidOperationException($"NTSTATUS 0x{(uint)estado:X8}");
                }
                throw new InvalidOperationException("tamaño inestable");
            }
            finally
            {
                if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
                CloseHandle(h);
            }
        }

        public static string Elevacion(int pid)
        {
            IntPtr h, token = IntPtr.Zero;
            try { h = Abrir(pid, PROCESS_QUERY_LIMITED_INFORMATION); }
            catch (Win32Exception w) when (w.NativeErrorCode == ERROR_ACCESS_DENIED) { return "elevada o protegida (acceso denegado al abrirla)"; }
            try
            {
                if (!OpenProcessToken(h, TOKEN_QUERY, out token))
                {
                    var error = Marshal.GetLastWin32Error();
                    if (error == ERROR_ACCESS_DENIED) return "elevada o protegida (acceso denegado a su token)";
                    throw new Win32Exception(error);
                }
                if (!GetTokenInformation(token, TokenElevation, out var elevado, sizeof(int), out _))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                return FormatoDiagnostico.Elevada(elevado);
            }
            finally
            {
                if (token != IntPtr.Zero) CloseHandle(token);
                CloseHandle(h);
            }
        }

        public static string Padre(int pid, DateTime? inicioHijo)
        {
            var procesos = new Dictionary<uint, (uint Padre, string Nombre)>();
            var snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snap == IntPtr.Zero || snap == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                var e = new ProcessEntry32 { dwSize = (uint)Marshal.SizeOf<ProcessEntry32>() };
                for (var ok = Process32FirstW(snap, ref e); ok; ok = Process32NextW(snap, ref e))
                    procesos[e.th32ProcessID] = (e.th32ParentProcessID, e.szExeFile);
            }
            finally { CloseHandle(snap); }

            if (!procesos.TryGetValue((uint)pid, out var yo)) return "el proceso ya no está en la lista";
            string? nombre = null;
            DateTime? inicioPadre = null;
            try
            {
                using var p = Process.GetProcessById((int)yo.Padre);
                nombre = procesos.TryGetValue(yo.Padre, out var d) ? d.Nombre : p.ProcessName;
                try { inicioPadre = p.StartTime; } catch (Exception) { /* sin hora: no se puede comparar */ }
            }
            catch (ArgumentException) { /* el padre ya no existe */ }
            return FormatoDiagnostico.Padre((int)yo.Padre, nombre, inicioPadre, inicioHijo ?? InicioDe(pid));
        }

        private static DateTime? InicioDe(int pid)
        {
            try { using var p = Process.GetProcessById(pid); return p.StartTime; }
            catch (Exception) { return null; }
        }

        /// <summary>Cola de clientlog.txt (junto al exe del proceso, o el de la instalación si no se sabe). FileShare.ReadWrite: la radio lo tiene abierto.</summary>
        public static string ClientLog(Contexto c)
        {
            string? carpeta = null;
            var respaldo = false;
            try { if (!string.IsNullOrEmpty(c.RutaExe)) carpeta = Path.GetDirectoryName(c.RutaExe); }
            catch (Exception) { /* se usa el respaldo */ }
            if (carpeta is null) { carpeta = c.CarpetaCliente; respaldo = true; }
            if (carpeta is null) return "sin carpeta donde buscarlo";

            var ruta = Path.Combine(carpeta, "clientlog.txt");
            if (!File.Exists(ruta)) return $"no existe{(respaldo ? " en la carpeta de la instalación" : "")}";
            var lineas = LeerCola(ruta);
            var texto = FormatoDiagnostico.ClientLog(lineas, c.Inicio);
            return respaldo ? $"(carpeta de la instalación) {texto}" : texto;
        }

        public static List<string> LeerCola(string ruta)
        {
            using var fs = new FileStream(ruta, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var desde = Math.Max(0, fs.Length - MaxBytesCola);
            fs.Seek(desde, SeekOrigin.Begin);
            using var sr = new StreamReader(fs, new UTF8Encoding(false), true);
            if (desde > 0) sr.ReadLine(); // la primera línea de la cola suele venir cortada
            var lineas = new List<string>();
            string? l;
            while ((l = sr.ReadLine()) is not null) lineas.Add(l);
            return lineas;
        }

        /// <summary>
        /// Antivirus registrados en el Centro de seguridad de Windows (root\SecurityCenter2, AntiVirusProduct.displayName), por WMI con
        /// COM tardío: sin paquetes extra. Con el tope de tiempo del diagnóstico por encima.
        /// </summary>
        public static List<string> NombresAntivirus()
        {
            var tipo = Type.GetTypeFromProgID("WbemScripting.SWbemLocator") ?? throw new InvalidOperationException("WMI no disponible");
            dynamic localizador = Activator.CreateInstance(tipo)!;
            dynamic servicio = localizador.ConnectServer(".", @"root\SecurityCenter2");
            dynamic resultado = servicio.ExecQuery("SELECT displayName FROM AntiVirusProduct");
            var nombres = new List<string>();
            int total = resultado.Count;
            for (var i = 0; i < total; i++)
            {
                // Properties_.Item("...") y no o.displayName: el binder dinámico acierta con el primer producto y da E_FAIL con los siguientes (visto 2026-12-01)
                dynamic o = resultado.ItemIndex(i);
                string? n = o.Properties_.Item("displayName").Value;
                if (!string.IsNullOrWhiteSpace(n) && !nombres.Contains(n)) nombres.Add(n);
            }
            return nombres;
        }
    }
}
