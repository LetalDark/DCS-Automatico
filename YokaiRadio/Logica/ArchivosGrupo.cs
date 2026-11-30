using System.Security.Cryptography;
using System.Text.Json;

namespace YokaiRadio.Logica;

public sealed record ArchivoGrupo(string Nombre, bool Obligatorio);

public enum DecisionArchivo
{
    /// <summary>No existe en local: se instala siempre (aunque sea opcional), sin preguntar.</summary>
    Instalar,
    /// <summary>Obligatorio cuyo contenido difiere del repo: se sustituye.</summary>
    Sustituir,
    /// <summary>Opcional que difiere y cuyo contenido en el repo cambio desde la ultima vez que se ofrecio: se pregunta.</summary>
    Preguntar,
    /// <summary>Opcional que difiere y del que no hay memoria: se da por bueno el contenido del repo de hoy como punto de partida, sin tocar ni preguntar.</summary>
    TomarComoBase,
    /// <summary>Igual que el repo, u opcional que difiere pero cuyo contenido del repo ya se ofrecio.</summary>
    SinCambios,
}

/// <summary>Los 12 archivos del grupo (los mismos y en el mismo orden que Update-CustomSRSFiles del ps1) y su decision de descarga por contenido.</summary>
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

    public static string UrlRaw(string nombre) =>
        $"https://raw.githubusercontent.com/{Repo}/refs/heads/main/{nombre}";

    public static string Sha256(byte[] contenido) => Convert.ToHexString(SHA256.HashData(contenido)).ToLowerInvariant();

    /// <summary>
    /// Decide por contenido (SHA-256), sin fechas ni API. Sin copia local se instala; igual al repo no se toca; un obligatorio que
    /// difiere se sustituye. Un opcional que difiere (SC-Radio reescribe los .cfg: casi siempre difieren) solo se pregunta si el
    /// contenido del repo cambio desde la ultima vez que se ofrecio (<paramref name="hashVisto"/>); sin memoria, se toma el de hoy
    /// como punto de partida. FavouriteServers.csv no pasa por aqui: se fusiona siempre.
    /// </summary>
    public static DecisionArchivo Decidir(ArchivoGrupo archivo, string? hashLocal, string hashRemoto, string? hashVisto)
    {
        if (hashLocal is null) return DecisionArchivo.Instalar;
        if (string.Equals(hashLocal, hashRemoto, StringComparison.OrdinalIgnoreCase)) return DecisionArchivo.SinCambios;
        if (archivo.Obligatorio) return DecisionArchivo.Sustituir;
        if (hashVisto is null) return DecisionArchivo.TomarComoBase;
        return string.Equals(hashVisto, hashRemoto, StringComparison.OrdinalIgnoreCase) ? DecisionArchivo.SinCambios : DecisionArchivo.Preguntar;
    }

    /// <summary>Un archivo opcional que ya existe en local pide confirmacion antes de sobrescribirse.</summary>
    public static bool PideConfirmacion(ArchivoGrupo archivo, bool existeEnLocal) => !archivo.Obligatorio && existeEnLocal;
}

/// <summary>
/// Memoria de los opcionales: SHA-256 del contenido del repo que ya se instalo, se acepto o se rechazo, por nombre. Formato
/// {"Hashes":{"global.cfg":"..."}} en SRS-CustomFiles-Hashes.json (junto a los archivos, en Client).
/// </summary>
public static class HashesVistos
{
    public const string NombreArchivo = "SRS-CustomFiles-Hashes.json";

    /// <summary>Lanza si el JSON no se entiende (el llamador empieza de cero).</summary>
    public static Dictionary<string, string> Leer(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var r = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (doc.RootElement.ValueKind != JsonValueKind.Object) return r;
        foreach (var p in doc.RootElement.EnumerateObject())
        {
            if (!string.Equals(p.Name, "Hashes", StringComparison.OrdinalIgnoreCase) || p.Value.ValueKind != JsonValueKind.Object) continue;
            foreach (var h in p.Value.EnumerateObject())
                if (h.Value.ValueKind == JsonValueKind.String && !string.IsNullOrEmpty(h.Value.GetString())) r[h.Name] = h.Value.GetString()!;
        }
        return r;
    }

    public static string Escribir(IReadOnlyDictionary<string, string> hashes) =>
        JsonSerializer.Serialize(new { Hashes = hashes.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase).ToDictionary(kv => kv.Key, kv => kv.Value) },
            new JsonSerializerOptions { WriteIndented = true });
}
