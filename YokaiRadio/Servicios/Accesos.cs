using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace YokaiRadio.Servicios;

/// <summary>Un acceso directo que el ps1 migrador cambio hacia el exe (o creo): como era antes, para poder devolverlo.</summary>
public sealed class EntradaAcceso
{
    public string Ruta { get; set; } = "";
    public string Objetivo { get; set; } = "";
    public string Argumentos { get; set; } = "";
    public string DirTrabajo { get; set; } = "";
    public string Icono { get; set; } = "";
    public int Ventana { get; set; } = 1;
    /// <summary>True = lo creo el migrador (el del menu Inicio): al volver atras se borra en vez de restaurarse.</summary>
    public bool Creado { get; set; }
}

public sealed class ManifiestoAccesos
{
    public List<EntradaAcceso> Accesos { get; set; } = new();
}

public sealed record ResultadoRestauracion(int Restaurados, int Borrados, int Omitidos, int Fallos);

/// <summary>
/// Vuelta atras de los accesos directos (canal.txt = ps1). El ps1 migrador (canal exe-accesos) apunta en
/// <c>accesos.json</c>, junto al exe, como era cada acceso que cambio; aqui se devuelven a como estaban.
/// Un acceso que ya no apunta a YokaiRadio.exe (lo cambio el usuario) o que ya no existe no se toca.
/// </summary>
public static class Accesos
{
    public const string NombreManifiesto = "accesos.json";
    public const string NombreExe = "YokaiRadio.exe";

    private static readonly JsonSerializerOptions OpcionesJson = new() { PropertyNameCaseInsensitive = true };

    public static string RutaManifiesto(string carpetaExe) => Path.Combine(carpetaExe, NombreManifiesto);

    /// <summary>Null si no hay manifiesto o no se puede leer.</summary>
    public static ManifiestoAccesos? LeerManifiesto(string carpetaExe)
    {
        try
        {
            var ruta = RutaManifiesto(carpetaExe);
            if (!File.Exists(ruta)) return null;
            return JsonSerializer.Deserialize<ManifiestoAccesos>(File.ReadAllText(ruta), OpcionesJson);
        }
        catch (Exception ex)
        {
            Registro.Aviso($"accesos.json ilegible: {ex.Message}");
            return null;
        }
    }

    /// <summary>
    /// Devuelve los accesos a como eran y borra el manifiesto. Sin manifiesto no hace nada. Nunca lanza.
    /// Solo escribe en accesos directos que apuntan a YokaiRadio.exe.
    /// </summary>
    public static ResultadoRestauracion Restaurar(string carpetaExe)
    {
        var manifiesto = LeerManifiesto(carpetaExe);
        if (manifiesto is null) return new ResultadoRestauracion(0, 0, 0, 0);

        int restaurados = 0, borrados = 0, omitidos = 0, fallos = 0;
        foreach (var e in manifiesto.Accesos)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(e.Ruta) || !File.Exists(e.Ruta)) { omitidos++; continue; }
                var actual = LeerEnlace(e.Ruta);
                if (actual is null || !string.Equals(Path.GetFileName(actual.Objetivo), NombreExe, StringComparison.OrdinalIgnoreCase))
                {
                    Registro.Info($"Acceso {e.Ruta}: ya no apunta al exe, no se toca");
                    omitidos++;
                    continue;
                }
                if (e.Creado)
                {
                    File.Delete(e.Ruta);
                    Registro.Info($"Acceso creado por el migrador, borrado: {e.Ruta}");
                    borrados++;
                    continue;
                }
                EscribirEnlace(e.Ruta, e);
                Registro.Info($"Acceso devuelto a {e.Objetivo}: {e.Ruta}");
                restaurados++;
            }
            catch (Exception ex)
            {
                Registro.Aviso($"No se pudo devolver el acceso {e.Ruta}: {ex.Message}");
                fallos++;
            }
        }

        // Si algun acceso fallo, el manifiesto se queda para intentarlo otra vez.
        if (fallos == 0)
        {
            try { File.Delete(RutaManifiesto(carpetaExe)); }
            catch (Exception ex) { Registro.Aviso($"No se pudo borrar accesos.json: {ex.Message}"); }
        }
        return new ResultadoRestauracion(restaurados, borrados, omitidos, fallos);
    }

    // === Accesos directos (.lnk) por WScript.Shell, por reflexion (sin referencias COM) ===

    private static object? Invocar(object objeto, string nombre, BindingFlags tipo, params object?[]? args) =>
        objeto.GetType().InvokeMember(nombre, tipo, null, objeto, args);

    public static EntradaAcceso? LeerEnlace(string ruta)
    {
        object? shell = null, enlace = null;
        try
        {
            var tipo = Type.GetTypeFromProgID("WScript.Shell") ?? throw new InvalidOperationException("WScript.Shell no disponible");
            shell = Activator.CreateInstance(tipo)!;
            enlace = Invocar(shell, "CreateShortcut", BindingFlags.InvokeMethod, ruta)!;
            string Leer(string campo) => Invocar(enlace, campo, BindingFlags.GetProperty) as string ?? "";
            return new EntradaAcceso
            {
                Ruta = ruta,
                Objetivo = Leer("TargetPath"),
                Argumentos = Leer("Arguments"),
                DirTrabajo = Leer("WorkingDirectory"),
                Icono = Leer("IconLocation"),
                Ventana = Invocar(enlace, "WindowStyle", BindingFlags.GetProperty) is int v ? v : 1,
            };
        }
        catch (Exception ex)
        {
            Registro.Aviso($"No se pudo leer el acceso {ruta}: {ex.Message}");
            return null;
        }
        finally
        {
            if (enlace is not null) Marshal.FinalReleaseComObject(enlace);
            if (shell is not null) Marshal.FinalReleaseComObject(shell);
        }
    }

    public static void EscribirEnlace(string ruta, EntradaAcceso datos)
    {
        object? shell = null, enlace = null;
        try
        {
            var tipo = Type.GetTypeFromProgID("WScript.Shell") ?? throw new InvalidOperationException("WScript.Shell no disponible");
            shell = Activator.CreateInstance(tipo)!;
            enlace = Invocar(shell, "CreateShortcut", BindingFlags.InvokeMethod, ruta)!;
            Invocar(enlace, "TargetPath", BindingFlags.SetProperty, datos.Objetivo);
            Invocar(enlace, "Arguments", BindingFlags.SetProperty, datos.Argumentos);
            Invocar(enlace, "WorkingDirectory", BindingFlags.SetProperty, datos.DirTrabajo);
            if (!string.IsNullOrWhiteSpace(datos.Icono)) Invocar(enlace, "IconLocation", BindingFlags.SetProperty, datos.Icono);
            Invocar(enlace, "WindowStyle", BindingFlags.SetProperty, datos.Ventana);
            Invocar(enlace, "Save", BindingFlags.InvokeMethod);
        }
        finally
        {
            if (enlace is not null) Marshal.FinalReleaseComObject(enlace);
            if (shell is not null) Marshal.FinalReleaseComObject(shell);
        }
    }
}
