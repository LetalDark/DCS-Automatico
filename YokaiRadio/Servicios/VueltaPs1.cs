using System.Diagnostics;
using System.IO;
using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

public enum EstadoVuelta
{
    /// <summary>El canal no es ps1 (o no se pudo leer): el exe sigue su camino.</summary>
    NoAplica,
    /// <summary>Accesos devueltos y SRS-Launcher.cmd lanzado: este proceso debe salir.</summary>
    Vuelto,
    /// <summary>El canal dice ps1 pero no se pudo dejar todo listo (no hay .cmd): el exe sigue su camino.</summary>
    Fallo,
}

public sealed record ResultadoVuelta(EstadoVuelta Estado, string? Detalle);

/// <summary>
/// Vuelta atras de la migracion: si <c>canal.txt</c> (rama main) dice <c>ps1</c>, se devuelven los accesos directos que
/// cambio el ps1 migrador, se lanza SRS-Launcher.cmd y el exe sale. Solo una lectura explicita de "ps1" provoca la vuelta:
/// sin red o con un canal.txt ilegible el exe se queda (a diferencia del ps1, que sin red hace el flujo de siempre).
/// </summary>
public static class VueltaPs1
{
    public const string UrlCanal = "https://raw.githubusercontent.com/LetalDark/DCS-Automatico/refs/heads/main/canal.txt";
    public const string UrlCmd = "https://raw.githubusercontent.com/LetalDark/DCS-Automatico/refs/heads/main/SRS-Launcher.cmd";
    public const string NombreCmd = "SRS-Launcher.cmd";
    /// <summary>Variable de entorno que el exe pone al lanzar el .cmd: el ps1 la ve y no vuelve a pasar el control al exe (evita un bucle si canal.txt cambiara entre medias).</summary>
    public const string VariableSinExe = "YOKAI_SIN_EXE";

    /// <summary>
    /// Lee canal.txt. <paramref name="fuente"/>: null = la rama main del repo; una URL http(s) o un archivo (pruebas).
    /// Null = no se pudo leer o no se entiende.
    /// </summary>
    public static async Task<Canal?> LeerCanalAsync(string? fuente, CancellationToken ct)
    {
        string? texto;
        if (fuente is null || fuente.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || fuente.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            texto = await Red.LeerTextoAsync(fuente ?? UrlCanal, 5, ct).ConfigureAwait(true);
        }
        else
        {
            try { texto = File.Exists(fuente) ? File.ReadAllText(fuente) : null; }
            catch { texto = null; }
        }
        return Canales.Parsear(texto);
    }

    /// <summary>
    /// Si el canal es ps1: asegura SRS-Launcher.cmd en <paramref name="cliente"/> (lo baja si falta), devuelve los accesos
    /// directos (<see cref="Accesos.Restaurar"/>) y lo lanza con <paramref name="lanzar"/> (cmd, carpeta de trabajo; true = arrancado).
    /// </summary>
    public static async Task<ResultadoVuelta> VolverSiHaceFaltaAsync(
        string? fuenteCanal, string carpetaExe, string cliente, CancellationToken ct,
        Func<string, string, bool>? lanzar = null, Func<string, string, CancellationToken, Task<bool>>? descargarCmd = null)
    {
        var canal = await LeerCanalAsync(fuenteCanal, ct).ConfigureAwait(true);
        Registro.Info($"Canal del launcher: {(canal is null ? "no se pudo leer (el exe sigue)" : canal.Value.ToString())}");
        if (canal != Canal.Ps1) return new ResultadoVuelta(EstadoVuelta.NoAplica, null);

        var cmd = Path.Combine(cliente, NombreCmd);
        if (!File.Exists(cmd))
        {
            Registro.Info($"No existe {cmd}: se baja de {UrlCmd}");
            Directory.CreateDirectory(cliente);
            var bajado = descargarCmd is null
                ? (await Red.DescargarArchivoAsync(UrlCmd, cmd, ct).ConfigureAwait(true)).Exito
                : await descargarCmd(UrlCmd, cmd, ct).ConfigureAwait(true);
            if (!bajado || !File.Exists(cmd))
                return new ResultadoVuelta(EstadoVuelta.Fallo, "no se pudo bajar SRS-Launcher.cmd");
        }

        var r = await Task.Run(() => Accesos.Restaurar(carpetaExe), CancellationToken.None).ConfigureAwait(true);
        Registro.Info($"Accesos devueltos: {r.Restaurados}, borrados: {r.Borrados}, sin tocar: {r.Omitidos}, con fallo: {r.Fallos}");

        var ok = (lanzar ?? LanzarCmd)(cmd, cliente);
        return ok
            ? new ResultadoVuelta(EstadoVuelta.Vuelto, null)
            : new ResultadoVuelta(EstadoVuelta.Fallo, "no se pudo lanzar SRS-Launcher.cmd");
    }

    private static bool LanzarCmd(string cmd, string carpetaTrabajo)
    {
        try
        {
            var info = new ProcessStartInfo("cmd.exe")
            {
                WorkingDirectory = carpetaTrabajo,
                UseShellExecute = false,
            };
            info.ArgumentList.Add("/c");
            info.ArgumentList.Add(cmd);
            info.Environment[VariableSinExe] = "1";
            using var p = Process.Start(info);
            return p is not null;
        }
        catch (Exception ex)
        {
            Registro.Error($"No se pudo lanzar {cmd}: {ex.Message}");
            return false;
        }
    }
}
