using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

public enum EstadoLauncher
{
    /// <summary>Ya es la ultima (o mas nueva que la publicada).</summary>
    AlDia,
    /// <summary>No se pudo saber (sin red, sin releases, respuesta rara) o no aplica: se sigue con la actual.</summary>
    SinComprobar,
    /// <summary>Habia una version nueva pero no se pudo instalar: todo deshecho, se sigue con la actual.</summary>
    Fallo,
    /// <summary>Exe sustituido y relanzado: este proceso tiene que salir sin hacer nada mas.</summary>
    Relanzado,
}

public sealed record ResultadoLauncher(EstadoLauncher Estado, string Detalle, string? VersionNueva = null);

/// <summary>
/// Autoactualizacion del exe. Baja YokaiRadio.exe y YokaiRadio.exe.sha256 de la ultima release a ".new", comprueba el
/// hash y que el exe nuevo dice la version anunciada, renombra exe -> ".old" y ".new" -> exe (Windows deja renombrar un exe
/// en marcha) y relanza con los mismos argumentos; el proceso nuevo borra ".old". Cualquier fallo deshace lo hecho.
/// El hash de la release garantiza que la descarga llego entera; no es una firma (quien puede publicar la release puede
/// publicar tambien el hash).
/// Sin ConfigureAwait(false) a proposito: los callbacks de estado tocan la ventana y tienen que ejecutarse en su hilo
/// (con una fuente de red la continuacion cambiaria de hilo y WPF lanzaria "el subproceso que realiza la llamada...").
/// </summary>
public sealed class AutoActualizador
{
    private readonly string _exe;
    private readonly Version _actual;
    private readonly IFuenteLauncher _fuente;
    private readonly IReadOnlyList<string> _argumentos;
    private readonly Action<string, IReadOnlyList<string>> _lanzar;
    private readonly Func<string, string?> _versionDeExe;
    private readonly TimeSpan _pausaReintento;

    /// <param name="lanzar">Arranca el exe nuevo con los argumentos; lanza si no pudo.</param>
    /// <param name="versionDeExe">ProductVersion de un exe (inyectable para pruebas).</param>
    public AutoActualizador(string exe, Version actual, IFuenteLauncher fuente, IReadOnlyList<string> argumentos,
        Action<string, IReadOnlyList<string>>? lanzar = null, Func<string, string?>? versionDeExe = null, TimeSpan? pausaReintento = null)
    {
        _exe = exe;
        _actual = actual;
        _fuente = fuente;
        _argumentos = argumentos;
        _lanzar = lanzar ?? LanzarDeVerdad;
        _versionDeExe = versionDeExe ?? (ruta => FileVersionInfo.GetVersionInfo(ruta).ProductVersion);
        _pausaReintento = pausaReintento ?? TimeSpan.FromMilliseconds(250);
    }

    public static void LanzarDeVerdad(string exe, IReadOnlyList<string> argumentos)
    {
        var info = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            WorkingDirectory = Path.GetDirectoryName(exe) ?? "",
        };
        foreach (var a in argumentos) info.ArgumentList.Add(a);
        using var proceso = Process.Start(info) ?? throw new InvalidOperationException("Process.Start no devolvió proceso");
    }

    /// <summary>
    /// Borra el ".old" que dejo la actualizacion anterior. El proceso viejo puede tardar un instante en salir
    /// (hasta ~5 s); si no se puede, se deja (la siguiente actualizacion lo intentara y, si no, no actualiza).
    /// </summary>
    public async Task LimpiarViejoAsync(CancellationToken ct)
    {
        var vieja = ActualizacionLauncher.RutaVieja(_exe);
        for (var i = 0; i < 20; i++)
        {
            if (!File.Exists(vieja)) return;
            try
            {
                File.Delete(vieja);
                Registro.Info("Borrado el launcher anterior (.old)");
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (i == 19) Registro.Aviso($"No se pudo borrar {Path.GetFileName(vieja)}: {ex.Message}");
            }
            await Task.Delay(_pausaReintento, ct);
        }
    }

    /// <summary>Comprueba y, si hay una version mayor, actualiza y relanza. Solo lanza si se cancela desde fuera.</summary>
    public async Task<ResultadoLauncher> ActualizarAsync(Action<string>? estado, IProgress<(long Hecho, long? Total, double Velocidad)>? progreso, CancellationToken ct)
    {
        var nueva = ActualizacionLauncher.RutaNueva(_exe);
        var hashNuevo = ActualizacionLauncher.RutaHashNueva(_exe);
        var vieja = ActualizacionLauncher.RutaVieja(_exe);
        var relanzado = false;
        var intercambiado = false;
        try
        {
            BorrarSilencioso(nueva, nueva + ".part", hashNuevo, hashNuevo + ".part");

            var consulta = await _fuente.ConsultarAsync(ct);
            if (!consulta.Exito)
            {
                Registro.Aviso($"Launcher: no se pudo comprobar la última versión ({consulta.Error})");
                return new ResultadoLauncher(EstadoLauncher.SinComprobar, consulta.Error ?? "sin datos");
            }

            var (accion, remota) = ActualizacionLauncher.Decidir(_actual, consulta.Version);
            Registro.Info($"Launcher: instalado {_actual.ToString(3)}; publicado {consulta.Version ?? "?"}; decisión {accion}");
            if (accion == AccionLauncher.Ilegible)
                return new ResultadoLauncher(EstadoLauncher.SinComprobar, $"versión publicada ilegible ({consulta.Version})");
            if (accion == AccionLauncher.Nada)
                return new ResultadoLauncher(EstadoLauncher.AlDia, _actual.ToString(3));

            var version = remota!.ToString();
            estado?.Invoke($"Actualizando el launcher a la versión {version}...");

            var descargaExe = await _fuente.DescargarAsync(version, ActualizacionLauncher.NombreExe, nueva, progreso, ct);
            if (!descargaExe.Exito) return Fallo($"no se pudo descargar el exe ({descargaExe.Error})");
            var descargaHash = await _fuente.DescargarAsync(version, ActualizacionLauncher.NombreHash, hashNuevo, null, ct);
            if (!descargaHash.Exito) return Fallo($"no se pudo descargar el hash ({descargaHash.Error})");

            var esperado = ActualizacionLauncher.ParsearHash(await File.ReadAllTextAsync(hashNuevo, ct));
            if (esperado is null) return Fallo("el archivo .sha256 no se entiende");
            var calculado = await HashArchivoAsync(nueva, ct);
            if (!ActualizacionLauncher.HashesIguales(esperado, calculado))
                return Fallo("el hash del exe descargado no coincide con el publicado");

            // Si el exe publicado dijera otra version, cada arranque lo bajaria y relanzaria sin fin: se comprueba antes de instalarlo.
            var dice = ActualizacionLauncher.ParsearVersionDeExe(_versionDeExe(nueva));
            if (dice is null || !dice.Equals(remota))
                return Fallo($"el exe descargado dice la versión {dice?.ToString() ?? "(ilegible)"} y la release es la {version}");

            // Intercambio. A partir de aqui cualquier fallo deshace con el .old.
            File.Move(_exe, vieja, overwrite: true);
            intercambiado = true;
            File.Move(nueva, _exe);

            _lanzar(_exe, _argumentos);
            relanzado = true;
            BorrarSilencioso(hashNuevo);
            Registro.Info($"Launcher actualizado a la versión {version} y relanzado");
            return new ResultadoLauncher(EstadoLauncher.Relanzado, version, version);
        }
        catch (OperationCanceledException)
        {
            if (intercambiado && !relanzado) Deshacer(vieja);
            BorrarSilencioso(nueva, nueva + ".part", hashNuevo, hashNuevo + ".part");
            throw;
        }
        catch (Exception ex)
        {
            if (intercambiado && !relanzado) Deshacer(vieja);
            return Fallo(ex.Message);
        }

        ResultadoLauncher Fallo(string motivo)
        {
            BorrarSilencioso(nueva, nueva + ".part", hashNuevo, hashNuevo + ".part");
            Registro.Error($"Launcher: no se pudo actualizar ({motivo}). Se sigue con la {_actual.ToString(3)}.");
            return new ResultadoLauncher(EstadoLauncher.Fallo, motivo);
        }
    }

    /// <summary>Vuelve a poner el exe de antes en su sitio (el nuevo, si estaba, se sustituye).</summary>
    private void Deshacer(string vieja)
    {
        for (var i = 0; i < 8; i++)
        {
            try
            {
                if (!File.Exists(vieja)) return; // nada que deshacer (el renombrado nunca llego a hacerse)
                File.Move(vieja, _exe, overwrite: true);
                Registro.Info("Launcher: actualización deshecha");
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (i == 7) Registro.Error($"Launcher: no se pudo deshacer la actualización ({ex.Message}); el exe anterior quedó como {Path.GetFileName(vieja)}");
                else Thread.Sleep(_pausaReintento);
            }
        }
    }

    private static async Task<string> HashArchivoAsync(string ruta, CancellationToken ct)
    {
        await using var f = new FileStream(ruta, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, useAsync: true);
        var hash = await SHA256.HashDataAsync(f, ct);
        return Convert.ToHexStringLower(hash);
    }

    private static void BorrarSilencioso(params string[] rutas)
    {
        foreach (var r in rutas)
        {
            try { File.Delete(r); } catch { }
        }
    }
}
