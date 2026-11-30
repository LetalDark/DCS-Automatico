using System.Globalization;
using System.Text.Json;

namespace YokaiRadio.Logica;

public sealed record ArchivoGrupo(string Nombre, bool Obligatorio);

public enum DecisionArchivo
{
    /// <summary>No existe en local: se descarga siempre (aunque sea opcional).</summary>
    DescargarNoExiste,
    /// <summary>La copia del repo es mas nueva que la local.</summary>
    ActualizarRemotoMasNuevo,
    /// <summary>La local es igual o mas reciente.</summary>
    NoActualizar,
}

/// <summary>Los 12 archivos del grupo (los mismos y en el mismo orden que Update-CustomSRSFiles del ps1) y su decision de descarga.</summary>
public static class ArchivosGrupo
{
    /// <summary>El ps1 los baja siempre de este repo y rama, aunque el fork sea otro.</summary>
    public const string Repo = "LetalDark/DCS-Automatico";
    public const string Csv = "FavouriteServers.csv";

    public static readonly IReadOnlyList<ArchivoGrupo> Lista = new ArchivoGrupo[]
    {
        new("awacs-radios-custom.json", true),
        new("FavouriteServers.csv", true),
        new("global.cfg", false),
        new("default.cfg", false),
        new("Global.txt", true),
        new("Comandancia.txt", true),
        new("Flotas.txt", true),
        new("Naves.txt", true),
        new("Tripulacion.txt", true),
        new("Terrestre.txt", true),
        new("Equipo-Terrestre.txt", true),
        new("Otros.txt", true),
    };

    public static string UrlApi(string nombre) =>
        $"https://api.github.com/repos/{Repo}/commits?path={nombre}&ref=main&per_page=1";

    public static string UrlRaw(string nombre) =>
        $"https://raw.githubusercontent.com/{Repo}/refs/heads/main/{nombre}";

    /// <summary>Misma regla que el ps1: sin copia local se descarga; con ella, solo si la remota es estrictamente mas nueva.</summary>
    public static DecisionArchivo Decidir(DateTime? fechaLocal, DateTime fechaRemota)
    {
        if (fechaLocal is null) return DecisionArchivo.DescargarNoExiste;
        return fechaRemota > fechaLocal.Value ? DecisionArchivo.ActualizarRemotoMasNuevo : DecisionArchivo.NoActualizar;
    }

    /// <summary>Un archivo opcional que ya existe en local pide confirmacion antes de sobrescribirse.</summary>
    public static bool PideConfirmacion(ArchivoGrupo archivo, bool existeEnLocal) => !archivo.Obligatorio && existeEnLocal;

    /// <summary>
    /// Fecha del primer commit de la respuesta de la API ("commit.committer.date"), en hora local.
    /// Null si la lista viene vacia (el archivo no tiene commits). Lanza si el JSON no tiene esa forma.
    /// </summary>
    public static DateTime? ParsearFechaCommit(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var raiz = doc.RootElement;
        if (raiz.ValueKind != JsonValueKind.Array || raiz.GetArrayLength() == 0) return null;
        var texto = raiz[0].GetProperty("commit").GetProperty("committer").GetProperty("date").GetString()
                    ?? throw new FormatException("La fecha del commit viene vacia.");
        return DateTimeOffset.Parse(texto, CultureInfo.InvariantCulture).UtcDateTime.ToLocalTime();
    }
}
