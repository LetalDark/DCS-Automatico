using System.IO;
using System.Globalization;
using System.Text.RegularExpressions;

namespace YokaiRadio.Logica;

/// <summary>Que hay que hacer con el propio launcher al arrancar.</summary>
public enum AccionLauncher
{
    /// <summary>Misma version o mas antigua: no se toca (nunca se baja de version).</summary>
    Nada,
    Actualizar,
    /// <summary>La version anunciada no se entiende (o no es del launcher): se sigue con la actual.</summary>
    Ilegible,
}

/// <summary>
/// Funciones puras de la autoactualizacion del exe (sin red ni disco). Las releases del launcher se llaman
/// <c>launcher-vX.Y.Z</c> (tres numeros, sin sufijos: las versiones con sufijo no se instalan).
/// </summary>
public static partial class ActualizacionLauncher
{
    public const string PrefijoTag = "launcher-v";
    public const string NombreExe = "YokaiRadio.exe";
    public const string NombreHash = "YokaiRadio.exe.sha256";
    public const string RepoPorDefecto = "LetalDark/DCS-Automatico";

    [GeneratedRegex(@"^(\d+)\.(\d+)\.(\d+)$")]
    private static partial Regex RegexVersion();

    [GeneratedRegex(@"^(\d+)\.(\d+)\.(\d+)")]
    private static partial Regex RegexInicio();

    [GeneratedRegex(@"^[0-9a-fA-F]{64}$")]
    private static partial Regex RegexHash();

    /// <summary>"1.0.1" (con o sin 'v' delante) -> 1.0.1. Exactamente tres numeros; todo lo demas, null.</summary>
    public static Version? ParsearVersion(string? texto)
    {
        if (string.IsNullOrWhiteSpace(texto)) return null;
        var m = RegexVersion().Match(texto.Trim().TrimStart('v', 'V'));
        return m.Success ? Construir(m) : null;
    }

    /// <summary>Version de un ProductVersion/FileVersion: los tres primeros numeros ("1.0.1", "1.0.1.0" o "1.0.1+abc" dan 1.0.1).</summary>
    public static Version? ParsearVersionDeExe(string? productVersion)
    {
        if (string.IsNullOrWhiteSpace(productVersion)) return null;
        var m = RegexInicio().Match(productVersion.Trim());
        return m.Success ? Construir(m) : null;
    }

    private static Version? Construir(Match m)
    {
        // Numeros absurdamente largos: no son una version.
        if (!int.TryParse(m.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var a) ||
            !int.TryParse(m.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var b) ||
            !int.TryParse(m.Groups[3].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var c))
            return null;
        return new Version(a, b, c);
    }

    /// <summary>"launcher-v1.0.1" -> "1.0.1"; cualquier otro tag (o una version con sufijo) -> null.</summary>
    public static string? VersionDeTag(string? tag)
    {
        if (tag is null || !tag.StartsWith(PrefijoTag, StringComparison.Ordinal)) return null;
        var v = ParsearVersion(tag[PrefijoTag.Length..]);
        return v?.ToString();
    }

    public static string Tag(string version) => PrefijoTag + version;

    public static bool EsMayor(Version candidata, Version actual) => candidata.CompareTo(actual) > 0;

    /// <summary>Decide con la version del exe en marcha y la que anuncia la fuente ("1.0.1").</summary>
    public static (AccionLauncher Accion, Version? Remota) Decidir(Version actual, string? versionRemota)
    {
        var remota = ParsearVersion(versionRemota);
        if (remota is null) return (AccionLauncher.Ilegible, null);
        return (EsMayor(remota, actual) ? AccionLauncher.Actualizar : AccionLauncher.Nada, remota);
    }

    /// <summary>
    /// Saca los 64 caracteres hexadecimales de un .sha256: la primera palabra de la primera linea con texto
    /// ("hash" a secas o "hash  YokaiRadio.exe" como sha256sum). Devuelve el hash en minusculas o null.
    /// </summary>
    public static string? ParsearHash(string? contenido)
    {
        if (contenido is null) return null;
        foreach (var linea in contenido.Split('\n'))
        {
            var texto = linea.Trim().TrimStart('﻿');
            if (texto.Length == 0) continue;
            var palabra = texto.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)[0];
            return RegexHash().IsMatch(palabra) ? palabra.ToLowerInvariant() : null;
        }
        return null;
    }

    public static bool HashesIguales(string? esperado, string? calculado) =>
        esperado is not null && calculado is not null && string.Equals(esperado, calculado, StringComparison.OrdinalIgnoreCase);

    /// <summary>Solo se actualiza el exe de verdad: con "dotnet YokaiRadio.dll" (pruebas) la ruta del proceso es dotnet.exe.</summary>
    public static bool EsExeActualizable(string? rutaProceso) =>
        !string.IsNullOrEmpty(rutaProceso) && string.Equals(Path.GetFileName(rutaProceso), NombreExe, StringComparison.OrdinalIgnoreCase);

    // Rutas de trabajo junto al exe.
    public static string RutaNueva(string exe) => exe + ".new";
    public static string RutaHashNueva(string exe) => exe + ".sha256.new";
    public static string RutaVieja(string exe) => exe + ".old";

    // URLs de GitHub. "baseRepo" = https://github.com/dueno/nombre (sustituible para pruebas).
    public static string BaseGitHub(string repo) => $"https://github.com/{repo}";
    public static string UrlUltima(string baseRepo) => $"{baseRepo.TrimEnd('/')}/releases/latest";
    public static string UrlAsset(string baseRepo, string version, string nombre) =>
        $"{baseRepo.TrimEnd('/')}/releases/download/{Tag(version)}/{nombre}";
}
