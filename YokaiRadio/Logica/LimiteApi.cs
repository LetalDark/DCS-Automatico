using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace YokaiRadio.Logica;

/// <summary>
/// Limitacion propia contra la API de GitHub sin autenticar (60 llamadas/h por IP) y formato de los dos archivos que comparte
/// con el ps1 en la carpeta Client: SRS-GitHub-API-Log.json ({"Calls":[...]}) y SRS-CustomFiles-Cache.json ({"Timestamp","Dates":{...}}).
/// </summary>
public static class LimiteApi
{
    public const int MaxLlamadasPorHora = 45;
    public const int MinSegundosEntreLlamadas = 60;
    public const int CacheMinutos = 10;

    private static readonly JsonSerializerOptions Escritura = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping, // sin + en los "+01:00"
    };

    /// <summary>Las marcas de la ultima hora, en el orden del archivo. Las que no se pueden leer se descartan (como el ps1).</summary>
    public static List<DateTime> Recientes(IEnumerable<string> marcas, DateTime ahora)
    {
        var lista = new List<DateTime>();
        foreach (var marca in marcas)
        {
            if (!DateTime.TryParse(marca, CultureInfo.InvariantCulture, DateTimeStyles.None, out var hora)) continue;
            if ((ahora - hora).TotalMinutes < 60) lista.Add(hora);
        }
        return lista;
    }

    /// <summary>
    /// Si se puede hacer una tanda de <paramref name="cuantas"/> llamadas: caben en las 45/h y la ultima fue hace 60 s o mas.
    /// La "ultima" es la ultima marca del archivo, no la mas reciente (igual que el ps1).
    /// </summary>
    public static (bool Puede, string? Motivo) Evaluar(IReadOnlyList<DateTime> recientes, int cuantas, DateTime ahora)
    {
        if (recientes.Count + cuantas > MaxLlamadasPorHora)
            return (false, $"{recientes.Count} llamadas en la última hora, no caben {cuantas} mas (max {MaxLlamadasPorHora})");
        if (recientes.Count > 0 && (ahora - recientes[^1]).TotalSeconds < MinSegundosEntreLlamadas)
            return (false, "solo se permite una tanda por minuto");
        return (true, null);
    }

    /// <summary>La cache vale si tiene menos de 10 minutos.</summary>
    public static bool CacheValida(DateTime marca, DateTime ahora) => (ahora - marca).TotalMinutes < CacheMinutos;

    // === Log de llamadas ===

    /// <summary>Lee las marcas de "Calls" (lista o texto suelto). Sin "Calls" = vacio. Lanza si el JSON es invalido.</summary>
    public static List<string> LeerLog(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var marcas = new List<string>();
        if (doc.RootElement.ValueKind != JsonValueKind.Object) return marcas;
        foreach (var p in doc.RootElement.EnumerateObject())
        {
            if (!string.Equals(p.Name, "Calls", StringComparison.OrdinalIgnoreCase)) continue;
            if (p.Value.ValueKind == JsonValueKind.String) marcas.Add(p.Value.GetString() ?? "");
            else if (p.Value.ValueKind == JsonValueKind.Array)
                foreach (var e in p.Value.EnumerateArray())
                    if (e.ValueKind == JsonValueKind.String) marcas.Add(e.GetString() ?? "");
        }
        return marcas;
    }

    public static string EscribirLog(IEnumerable<string> marcas) =>
        JsonSerializer.Serialize(new { Calls = marcas.ToArray() }, Escritura);

    public static string Marca(DateTime hora) => hora.ToString("o", CultureInfo.InvariantCulture);

    // === Cache de fechas ===

    /// <summary>Lee la cache completa o lanza (si algo no se entiende, se descarta toda, como el ps1).</summary>
    public static (DateTime Marca, Dictionary<string, DateTime> Fechas) LeerCache(string json)
    {
        using var doc = JsonDocument.Parse(json);
        DateTime? marca = null;
        var fechas = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in doc.RootElement.EnumerateObject())
        {
            if (string.Equals(p.Name, "Timestamp", StringComparison.OrdinalIgnoreCase))
                marca = DateTime.Parse(p.Value.GetString()!, CultureInfo.InvariantCulture);
            else if (string.Equals(p.Name, "Dates", StringComparison.OrdinalIgnoreCase))
                foreach (var d in p.Value.EnumerateObject())
                    fechas[d.Name] = DateTime.Parse(d.Value.GetString()!, CultureInfo.InvariantCulture);
        }
        if (marca is null) throw new FormatException("La cache no tiene Timestamp.");
        return (marca.Value, fechas);
    }

    public static string EscribirCache(DateTime marca, IReadOnlyDictionary<string, DateTime> fechas) =>
        JsonSerializer.Serialize(new
        {
            Timestamp = Marca(marca),
            Dates = fechas.ToDictionary(kv => kv.Key, kv => Marca(kv.Value)),
        }, Escritura);
}
