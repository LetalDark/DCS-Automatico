using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace YokaiRadio.Logica;

/// <summary>
/// Texto del diagnóstico de un SR-ClientRadio que no se ve (launcher-log.txt, una línea por proceso).
/// Funciones puras: lo que se lee del sistema está en <c>Servicios/DiagnosticoProceso.cs</c>.
/// Nunca debe salir una contraseña: <see cref="Limpiar"/> tapa lo que parezca una, aunque el launcher no pasa la contraseña
/// por la línea de comandos (va en el entorno del proceso, que este diagnóstico no lee).
/// </summary>
public static class FormatoDiagnostico
{
    public const int MaxValor = 700;
    public const int MaxLineaLog = 140;
    public const int LineasScRadio = 3;

    private static readonly Regex Secreto = new(
        @"(SRS_EAM_PASSWORD|pass(?:word|wd)?|contrase[nñ]a|clave)(\s*[=:]\s*)(""[^""]*""|\S+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex LineaLog = new(
        @"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\.\d+)?\s*\|[^|]*\|\s*(.*)$",
        RegexOptions.CultureInvariant);

    /// <summary>Una sola línea, sin caracteres de control, sin nada que parezca una contraseña y con tope de largo.</summary>
    public static string Limpiar(string? texto, int max = MaxValor)
    {
        if (string.IsNullOrEmpty(texto)) return "";
        var t = Secreto.Replace(texto, m => $"{m.Groups[1].Value}{m.Groups[2].Value}***");
        var sb = new StringBuilder(t.Length);
        var espacio = false;
        foreach (var c in t)
        {
            if (char.IsControl(c) || char.IsWhiteSpace(c)) { espacio = sb.Length > 0; continue; }
            if (espacio) { sb.Append(' '); espacio = false; }
            sb.Append(c);
        }
        var r = sb.ToString();
        return r.Length > max ? r[..max] + "…" : r;
    }

    /// <summary>Línea completa del log: "Diagnóstico PID n: campo valor; campo valor...". Un campo sin valor se omite.</summary>
    public static string Linea(int pid, IEnumerable<(string Nombre, string Valor)> campos)
    {
        var partes = campos
            .Select(c => (c.Nombre, Valor: Limpiar(c.Valor)))
            .Where(c => c.Valor.Length > 0)
            .Select(c => $"{c.Nombre} {c.Valor}");
        return $"Diagnóstico de la SR-ClientRadio PID {pid}: {string.Join("; ", partes)}";
    }

    /// <summary>Texto de un fallo de campo: nunca lleva el mensaje entero de la excepción, solo lo útil.</summary>
    public static string Fallo(Exception ex) => ex switch
    {
        System.ComponentModel.Win32Exception w => $"no disponible ({ErrorWin32(w.NativeErrorCode)})",
        UnauthorizedAccessException => "no disponible (acceso denegado)",
        InvalidOperationException or ArgumentException => $"no disponible ({Limpiar(ex.Message, 80)})",
        _ => $"no disponible ({ex.GetType().Name}: {Limpiar(ex.Message, 80)})",
    };

    public static string ErrorWin32(int codigo) => codigo switch
    {
        5 => "error 5, acceso denegado",
        6 => "error 6, manejador no válido",
        87 => "error 87, parámetro no válido",
        299 => "error 299, lectura parcial de la memoria del proceso",
        _ => $"error {codigo}",
    };

    /// <summary>"3 hilos (2 Wait:Suspended, 1 Running)": estado de cada hilo y, si espera, por qué (ProcessThread.ThreadState / WaitReason).</summary>
    public static string Hilos(IReadOnlyCollection<(string Estado, string? Espera)> hilos)
    {
        if (hilos.Count == 0) return "0 hilos";
        var grupos = hilos
            .GroupBy(h => string.IsNullOrEmpty(h.Espera) ? h.Estado : $"{h.Estado}:{h.Espera}")
            .OrderByDescending(g => g.Count()).ThenBy(g => g.Key, StringComparer.Ordinal)
            .Select(g => $"{g.Count()} {g.Key}");
        return $"{hilos.Count} {(hilos.Count == 1 ? "hilo" : "hilos")} ({string.Join(", ", grupos)})";
    }

    /// <summary>TOKEN_ELEVATION.TokenIsElevated: distinto de 0 = el proceso va elevado (administrador).</summary>
    public static string Elevada(int tokenIsElevated) => tokenIsElevated != 0 ? "sí" : "no";

    /// <summary>Tiempo de CPU consumido: 0 s = el proceso no ha llegado a ejecutar nada.</summary>
    public static string Cpu(TimeSpan t) => $"{t.TotalSeconds.ToString("0.00", CultureInfo.InvariantCulture)} s";

    /// <summary>Un padre más nuevo que su hijo es imposible: su PID se reutilizó y el padre de verdad ya no existe.</summary>
    public static bool PadreMasNuevo(DateTime? inicioPadre, DateTime? inicioHijo) =>
        inicioPadre is { } p && inicioHijo is { } h && p > h;

    public static string Padre(int ppid, string? nombre, DateTime? inicioPadre, DateTime? inicioHijo)
    {
        if (nombre is null) return $"PID {ppid} (ya no existe)";
        var inicio = inicioPadre is { } i ? i.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) : "desconocido";
        var aviso = PadreMasNuevo(inicioPadre, inicioHijo) ? " - MÁS NUEVO QUE EL HIJO: PID reutilizado, el padre real ya salió" : "";
        return $"PID {ppid} {nombre}, inicio {inicio}{aviso}";
    }

    /// <summary>
    /// Resumen de la cola de clientlog.txt. De cada línea solo se usa la hora; el texto solo de las que hablan de "SC-Radio"
    /// (las últimas <see cref="LineasScRadio"/>). Con la hora de inicio del proceso dice cuántas líneas escribió desde entonces
    /// (0 = el proceso no ha llegado a escribir nada) y marca las de antes como anteriores.
    /// </summary>
    public static string ClientLog(IEnumerable<string> lineasCola, DateTime? inicioProceso)
    {
        var parseadas = new List<(DateTime Hora, string Mensaje)>();
        foreach (var l in lineasCola)
        {
            var m = LineaLog.Match(l);
            if (!m.Success) continue;
            if (!DateTime.TryParseExact(m.Groups[1].Value, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var hora)) continue;
            parseadas.Add((hora, m.Groups[2].Value));
        }
        if (parseadas.Count == 0) return "sin líneas con hora en la cola";

        var f = (DateTime d) => d.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
        var partes = new List<string> { $"última línea {f(parseadas[^1].Hora)}" };
        if (inicioProceso is { } ini)
        {
            var desde = parseadas.Count(p => p.Hora >= ini.AddSeconds(-1));
            partes.Add($"{desde} líneas desde el inicio del proceso");
        }
        foreach (var p in parseadas.Where(p => p.Mensaje.Contains("SC-Radio", StringComparison.Ordinal)).TakeLast(LineasScRadio))
        {
            var antes = inicioProceso is { } i2 && p.Hora < i2.AddSeconds(-1) ? " (anterior al proceso)" : "";
            partes.Add($"[{f(p.Hora)}{antes}] {Limpiar(p.Mensaje, MaxLineaLog)}");
        }
        return string.Join(", ", partes);
    }

    public static string Antivirus(IReadOnlyCollection<string> nombres) =>
        nombres.Count == 0 ? "ninguno registrado en el Centro de seguridad" : string.Join(" + ", nombres.Select(n => Limpiar(n, 60)));
}
