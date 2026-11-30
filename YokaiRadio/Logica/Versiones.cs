using System.Globalization;

namespace YokaiRadio.Logica;

/// <summary>Que hay que hacer con SC-Radio al arrancar.</summary>
public enum AccionInstalacion
{
    Nada,
    Instalar,
    SustituirOficial,
    PreguntarActualizar,
}

/// <summary>Funciones puras de version (sin red ni disco). Replican la decision de SRS-Launcher.ps1.</summary>
public static class Versiones
{
    /// <summary>True si el ProductVersion es de SC-Radio (lleva "-sc."); una version oficial, vacia o ilegible no lo es.</summary>
    public static bool EsScRadio(string? productVersion) =>
        productVersion is not null && productVersion.Contains("-sc.", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Misma logica y mismo orden que el ps1: -Reinstalar, no instalado, version oficial (se sustituye sin preguntar),
    /// version distinta de la ultima (se pregunta). Las dos ultimas solo si se pudo saber la ultima version.
    /// La comparacion de versiones es por texto sin distinguir mayusculas, como el -ne de PowerShell.
    /// </summary>
    public static AccionInstalacion Decidir(bool reinstalar, bool instalado, string? versionInstalada, bool ultimaConocida, string? versionUltima)
    {
        if (reinstalar) return AccionInstalacion.Instalar;
        if (!instalado) return AccionInstalacion.Instalar;
        if (ultimaConocida && !EsScRadio(versionInstalada)) return AccionInstalacion.SustituirOficial;
        if (ultimaConocida && !string.Equals(versionInstalada, versionUltima, StringComparison.OrdinalIgnoreCase))
            return AccionInstalacion.PreguntarActualizar;
        return AccionInstalacion.Nada;
    }

    /// <summary>
    /// Saca la version de la URL a la que redirige releases/latest (.../releases/tag/&lt;version&gt;):
    /// ultimo segmento sin '/' final y sin 'v' inicial. Devuelve null si no es una URL de tag.
    /// (El ps1 aceptaba cualquier ultimo segmento salvo "latest"; aqui se exige "/tag/" para no tomar "releases" por una version.)
    /// </summary>
    public static string? ParsearVersionDeUri(Uri? uri)
    {
        if (uri is null) return null;
        var segmentos = uri.AbsoluteUri.TrimEnd('/').Split('/');
        if (segmentos.Length < 2) return null;
        if (!string.Equals(segmentos[^2], "tag", StringComparison.Ordinal)) return null;
        var version = segmentos[^1].TrimStart('v');
        return string.IsNullOrEmpty(version) || version == "latest" ? null : version;
    }

    public static string NombreZip(string version) => $"DCS-SimpleRadioStandalone-{version}.zip";

    public static string UrlDescarga(string repo, string version) =>
        $"https://github.com/{repo}/releases/download/{version}/{NombreZip(version)}";

    public static string UrlUltima(string repo) => $"https://github.com/{repo}/releases/latest";
}

/// <summary>Texto de progreso de descarga ("123 / 283 MB · 12 MB/s").</summary>
public static class Formato
{
    private static readonly CultureInfo Es = new("es-ES");
    private const double MB = 1024d * 1024d;

    public static string Progreso(long hecho, long? total, double bytesPorSegundo)
    {
        var parte = total is > 0
            ? $"{Mb(hecho)} / {Mb(total.Value)} MB"
            : $"{Mb(hecho)} MB";
        return $"{parte} · {Velocidad(bytesPorSegundo)} MB/s";
    }

    private static string Mb(long bytes) => (bytes / MB).ToString("0", Es);

    private static string Velocidad(double bytesPorSegundo)
    {
        var mb = Math.Max(0, bytesPorSegundo) / MB;
        return mb < 10 ? mb.ToString("0.0", Es) : mb.ToString("0", Es);
    }
}
