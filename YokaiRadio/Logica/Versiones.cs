using System.Globalization;
using System.IO;
using System.Text.Json;

namespace YokaiRadio.Logica;

/// <summary>Que hay que hacer con SC-Radio al arrancar.</summary>
public enum AccionInstalacion
{
    Nada,
    Instalar,
    SustituirOficial,
    /// <summary>Hay otra version de SC-Radio: se instala sola, sin preguntar.</summary>
    Actualizar,
}

/// <summary>Funciones puras de version (sin red ni disco). Replican la decision de SRS-Launcher.ps1.</summary>
public static class Versiones
{
    /// <summary>True si el ProductVersion es de SC-Radio (lleva "-sc."); una version oficial, vacia o ilegible no lo es.</summary>
    public static bool EsScRadio(string? productVersion) =>
        productVersion is not null && productVersion.Contains("-sc.", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Misma logica y mismo orden que el ps1: -Reinstalar, no instalado, version oficial (se sustituye sin preguntar),
    /// version distinta de la ultima (se actualiza sola; el ps1 preguntaba). Las dos ultimas solo si se pudo saber la ultima version.
    /// La comparacion de versiones es por texto sin distinguir mayusculas, como el -ne de PowerShell.
    /// </summary>
    public static AccionInstalacion Decidir(bool reinstalar, bool instalado, string? versionInstalada, bool ultimaConocida, string? versionUltima)
    {
        if (reinstalar) return AccionInstalacion.Instalar;
        if (!instalado) return AccionInstalacion.Instalar;
        if (ultimaConocida && !EsScRadio(versionInstalada)) return AccionInstalacion.SustituirOficial;
        if (ultimaConocida && !string.Equals(versionInstalada, versionUltima, StringComparison.OrdinalIgnoreCase))
            return AccionInstalacion.Actualizar;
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

    public static string UrlDescarga(string repo, string version) => UrlAsset(repo, version, NombreZip(version));

    public static string UrlAsset(string repo, string version, string nombre) =>
        $"https://github.com/{repo}/releases/download/{version}/{nombre}";

    public static string UrlUltima(string repo) => $"https://github.com/{repo}/releases/latest";
}

/// <summary>Los ZIP de una release, de menor a mayor: solo el exe, toda la carpeta Client y el paquete completo de siempre.</summary>
public enum Paquete { Exe, Cliente, Completo }

/// <summary>Un archivo de SC-Radio-Files-&lt;tag&gt;.json: ruta "LICENSE" o "Client/..." con '/', tamaño y SHA-256 en hexadecimal.</summary>
public sealed record ArchivoPaquete(string Ruta, long Tamano, string Sha256)
{
    public bool EsExe => string.Equals(Ruta, Paquetes.RutaExe, StringComparison.OrdinalIgnoreCase);
    /// <summary>Va en el ZIP del exe y en el de Client.</summary>
    public bool EnZipDelExe => EsExe || Ruta == Paquetes.RutaLicencia;
}

/// <summary>Descargas ligeras (funciones puras): nombres de los archivos de la release, lista de archivos y qué ZIP bajar.</summary>
public static class Paquetes
{
    public const string RutaExe = "Client/SR-ClientRadio.exe";
    /// <summary>La licencia (GPL) es lo único que va fuera de Client, en la raíz (donde ya la dejan las instalaciones de antes).</summary>
    public const string RutaLicencia = "LICENSE";

    public static string Nombre(Paquete paquete, string version) => paquete switch
    {
        Paquete.Exe => $"SC-Radio-Exe-{version}.zip",
        Paquete.Cliente => $"SC-Radio-Client-{version}.zip",
        _ => Versiones.NombreZip(version),
    };

    public static string NombreLista(string version) => $"SC-Radio-Files-{version}.json";

    /// <summary>
    /// Ruta relativa que no puede salir de la carpeta de instalación: "LICENSE" o algo que empieza por "Client/", separada con '/',
    /// sin "..", ".", tramos vacíos, unidades ni caracteres que Windows no admite (o que recorta: punto o espacio finales).
    /// </summary>
    public static bool RutaValida(string? ruta)
    {
        if (ruta == RutaLicencia) return true;
        if (ruta is null || !ruta.StartsWith("Client/", StringComparison.Ordinal)) return false;
        var prohibidos = Path.GetInvalidFileNameChars(); // incluye '\\', ':' y los de control
        return ruta.Split('/').All(t => t.Length > 0 && !t.EndsWith('.') && !t.EndsWith(' ') && t.IndexOfAny(prohibidos) < 0);
    }

    /// <summary>
    /// Lee SC-Radio-Files-&lt;tag&gt;.json. Null (con el motivo) si no se entiende, es de otra versión, no lista el exe o alguna
    /// entrada no vale: en ese caso no se usa nada de él.
    /// </summary>
    public static IReadOnlyList<ArchivoPaquete>? LeerLista(byte[] json, string version, out string motivo)
    {
        motivo = "";
        try
        {
            var texto = json.AsMemory();
            if (texto.Span.StartsWith("\uFEFF"u8)) texto = texto[3..];
            using var doc = JsonDocument.Parse(texto);
            var suya = doc.RootElement.GetProperty("version").GetString();
            if (!string.Equals(suya, version, StringComparison.OrdinalIgnoreCase))
            {
                motivo = $"es de la versión '{suya}'";
                return null;
            }

            var lista = new List<ArchivoPaquete>();
            var vistas = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var e in doc.RootElement.GetProperty("files").EnumerateArray())
            {
                var ruta = e.GetProperty("path").GetString();
                var tamano = e.GetProperty("size").GetInt64();
                var hash = e.GetProperty("sha256").GetString();
                if (!RutaValida(ruta) || !vistas.Add(ruta!))
                {
                    motivo = $"ruta no válida o repetida: '{ruta}'";
                    return null;
                }
                if (tamano < 0 || hash is not { Length: 64 } || !hash.All(char.IsAsciiHexDigit))
                {
                    motivo = $"tamaño o SHA-256 no válidos en '{ruta}'";
                    return null;
                }
                lista.Add(new ArchivoPaquete(ruta!, tamano, hash.ToLowerInvariant()));
            }
            if (!lista.Any(a => a.EsExe))
            {
                motivo = $"no lista {RutaExe}";
                return null;
            }
            return lista;
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
        {
            motivo = ex.Message;
            return null;
        }
    }

    /// <summary>
    /// Qué ZIP probar y en qué orden (si uno falla antes de tocar la instalación, el siguiente). <paramref name="distintos"/> son
    /// las rutas de la lista que faltan o difieren en lo instalado. Sin lista, solo el completo. Si como mucho difiere el exe, el
    /// del exe; con -Reinstalar (rehacer) se empieza por toda la carpeta Client.
    /// </summary>
    public static IReadOnlyList<Paquete> Orden(IReadOnlyList<ArchivoPaquete>? lista, IReadOnlyList<ArchivoPaquete> distintos, bool reinstalar)
    {
        if (lista is null) return new[] { Paquete.Completo };
        return !reinstalar && distintos.All(a => a.EsExe)
            ? new[] { Paquete.Exe, Paquete.Cliente, Paquete.Completo }
            : new[] { Paquete.Cliente, Paquete.Completo };
    }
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
