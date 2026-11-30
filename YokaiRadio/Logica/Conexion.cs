using System.Globalization;
using System.Text.RegularExpressions;

namespace YokaiRadio.Logica;

/// <summary>Una fila de FavouriteServers.csv. De la contraseña (columna 4) solo se sabe si está vacía: su valor nunca se lee.</summary>
public sealed record Favorito(string Nombre, string Direccion, bool Defecto, bool TienePass);

public enum ModoConexion
{
    /// <summary>Fork nuevo: solo -eam, SC-Radio conecta al favorito por defecto.</summary>
    Favorito,
    /// <summary>Fork anterior: -host=&lt;LastServer&gt; -eam.</summary>
    LastServer,
    /// <summary>Fork anterior y sin LastServer: se abre sin conectar.</summary>
    SinServidor,
}

/// <summary>Server = servidor al que se conecta (o null); Fav = favorito implicado (o null); NecesitaPass = hay que tener una contraseña propia para SRS_EAM_PASSWORD.</summary>
public sealed record PlanConexion(ModoConexion Modo, string? Server, Favorito? Fav, IReadOnlyList<string> Args, bool NecesitaPass);

/// <summary>
/// Funciones puras del final del ps1 (Test-ForkEamFavorito, Read-Favoritos, Get-FavoritoPorDefecto, Get-PlanAutoConexion,
/// Get-AvisoConexionManual y la lectura de las líneas "SC-Radio EAM:" de clientlog.txt). Sin disco ni red.
/// tools/probar-build.ps1 lleva una copia de las del ps1: si cambian aquí, mantenerlas iguales.
/// </summary>
public static class Conexion
{
    public const string MinimaForkEam = "2.4.1.0-sc.3";

    // [regex]::Match de PowerShell distingue mayusculas: "-SC." no cuenta (distinto de EsScRadio, que usa -like).
    private static readonly Regex PatronSc = new(@"^(\d+(?:\.\d+){1,3})-sc\.(\d+)");
    private static readonly Regex PatronLastServer = new(@"^LastServer=(.+)$", RegexOptions.IgnoreCase);
    private static readonly Regex PatronLineaEam = new(@"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\S* .*SC-Radio EAM: (.+?)\s*$", RegexOptions.IgnoreCase);

    /// <summary>SC-Radio entiende "-eam" sin "-host" desde la 2.4.1.0-sc.3. Una versión que no se entiende cuenta como anterior.</summary>
    public static bool EsForkEamFavorito(string? productVersion, string minima = MinimaForkEam)
    {
        var v = PatronSc.Match(productVersion ?? "");
        var m = PatronSc.Match(minima ?? "");
        if (!v.Success || !m.Success) return false;
        if (!Version.TryParse(v.Groups[1].Value, out var verV) || !Version.TryParse(m.Groups[1].Value, out var verM)) return false;
        if (verV != verM) return verV > verM;
        return int.Parse(v.Groups[2].Value, CultureInfo.InvariantCulture) >= int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture);
    }

    /// <summary>Mismo criterio que SC-Radio: nombre,direccion,defecto,contraseña; mínimo 3 columnas y la 3 debe ser True/False.</summary>
    public static List<Favorito> LeerFavoritos(IEnumerable<string> lineas)
    {
        var favs = new List<Favorito>();
        foreach (var linea in lineas)
        {
            var c = linea.Split(',');
            if (c.Length < 3 || !bool.TryParse(c[2], out var defecto)) continue;
            favs.Add(new Favorito(c[0], c[1], defecto, c.Length >= 4 && c[3].Trim() != ""));
        }
        return favs;
    }

    /// <summary>El primero con defecto True; si ninguno, el primero de la lista.</summary>
    public static Favorito? FavoritoPorDefecto(IEnumerable<Favorito> favs)
    {
        var lista = favs.ToList();
        return lista.FirstOrDefault(f => f.Defecto) ?? lista.FirstOrDefault();
    }

    /// <summary>Primera línea "LastServer=..." de global.cfg (sin distinguir mayúsculas, recortada), o null.</summary>
    public static string? LeerLastServer(IEnumerable<string> lineasCfg)
    {
        foreach (var linea in lineasCfg)
        {
            var m = PatronLastServer.Match(linea);
            if (m.Success) return m.Groups[1].Value.Trim();
        }
        return null;
    }

    public static PlanConexion Planear(string? productVersion, IEnumerable<Favorito> favs, string? lastServer)
    {
        var lista = favs.ToList();
        if (EsForkEamFavorito(productVersion))
        {
            var fav = FavoritoPorDefecto(lista);
            return new PlanConexion(ModoConexion.Favorito, fav?.Direccion, fav, new[] { "-eam" }, fav is not null && !fav.TienePass);
        }
        if (string.IsNullOrEmpty(lastServer))
            return new PlanConexion(ModoConexion.SinServidor, null, null, Array.Empty<string>(), false);

        // Mismo criterio que SC-Radio: el favorito cuya dirección es la del servidor (con o sin puerto). -eq/-like no distinguen mayúsculas.
        Favorito? encontrado = null;
        foreach (var f in lista)
        {
            if (string.Equals(f.Direccion, lastServer, StringComparison.OrdinalIgnoreCase)
                || f.Direccion.StartsWith(lastServer + ":", StringComparison.OrdinalIgnoreCase)
                || lastServer.StartsWith(f.Direccion + ":", StringComparison.OrdinalIgnoreCase))
            {
                encontrado = f;
                break;
            }
        }
        var necesita = encontrado is null || !encontrado.TienePass;
        return new PlanConexion(ModoConexion.LastServer, lastServer, encontrado, new[] { $"-host={lastServer}", "-eam" }, necesita);
    }

    /// <summary>
    /// Último "SC-Radio EAM: ..." de clientlog.txt escrito desde `inicio` (con 1 s de margen, como el ps1; la hora del log va
    /// al segundo). Recibe las últimas líneas del log. Devuelve el texto tras "SC-Radio EAM: " o null.
    /// </summary>
    public static string? BuscarResultadoEam(IEnumerable<string> lineas, DateTime inicio)
    {
        string? texto = null;
        foreach (var linea in lineas)
        {
            var m = PatronLineaEam.Match(linea);
            if (!m.Success) continue;
            if (!DateTime.TryParseExact(m.Groups[1].Value, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var cuando)) continue;
            if (cuando >= inicio.AddSeconds(-1)) texto = m.Groups[2].Value;
        }
        return texto;
    }

    /// <summary>Texto de "conecta a mano" según el fork (Get-AvisoConexionManual).</summary>
    public static string AvisoConexionManual(bool forkNuevo) => forkNuevo
        ? "pon la contraseña en Ajustes > Servidores (o marca el servidor con la estrella) y pulsa el icono de conexión del panel."
        : "pulsa el engranaje del panel de radios y conecta a mano.";
}
